"""Persistent budget accounting for the PC 3 gateway (issue #272).

The gateway's budgets used to be per-process dicts: a restart reset every
budget and N replicas multiplied the effective budget (issue #272). This
module moves the accounting behind a ``BudgetLedger`` — an atomic
compare-and-add primitive the gateway calls before any byte leaves.

Two implementations ship here:

- ``InMemoryBudgetLedger`` — the default. Lock-guarded, behavior-identical
  to the old dicts. Standalone kernels and tests use it.
- ``SqliteBudgetLedger`` — the durable reference implementation. Usage lives
  in a ``budget_usage`` table updated with an atomic
  ``UPDATE … WHERE used + delta <= limit RETURNING used``; every allowed
  charge also lands in an append-only ``budget_events`` trail. A restart
  re-opens the same file and the budget is still spent; replicas pointing at
  the same store aggregate automatically.

Deployment requirement (ADR-0019 rule 6): every gateway replica MUST point
at the same ledger. With per-replica ledgers the effective budget is
N × the signed budget — exactly the bypass this module closes. A production
deployment swaps in the same interface backed by the append-only audit store
(PostgreSQL) once the gateway is wired into the API.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class BudgetCharge:
    """The result of one atomic budget charge attempt.

    ``allowed`` is True only when the charge fit under ``limit``; a denied
    charge consumes nothing (the usage stays where it was).
    """

    key: str
    delta: int
    allowed: bool
    total_after: int  # the new total when allowed; the unchanged total when denied


class BudgetLedger(Protocol):
    """The atomic compare-and-add primitive the gateway charges budgets with."""

    def try_charge(self, key: str, delta: int, limit: int) -> BudgetCharge:
        """Atomically add ``delta`` to ``key`` if the total stays within ``limit``.

        Denied charges must not consume budget: this is one atomic
        compare-and-add, not a check-then-write (a check-then-write race
        would let concurrent requests each see room and each take it).
        """
        ...

    def used(self, key: str) -> int:
        """The total bytes charged against ``key`` so far."""
        ...


class InMemoryBudgetLedger:
    """Lock-guarded in-memory ledger — the default, identical to the old dicts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used: dict[str, int] = {}

    def try_charge(self, key: str, delta: int, limit: int) -> BudgetCharge:
        if delta <= 0:
            raise ValueError(f"budget delta must be positive, got {delta}")
        with self._lock:
            current = self._used.get(key, 0)
            new_total = current + delta
            if new_total > limit:
                return BudgetCharge(key=key, delta=delta, allowed=False, total_after=current)
            self._used[key] = new_total
            return BudgetCharge(key=key, delta=delta, allowed=True, total_after=new_total)

    def used(self, key: str) -> int:
        with self._lock:
            return self._used.get(key, 0)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS budget_usage (
    key  TEXT PRIMARY KEY,
    used INTEGER NOT NULL CHECK (used >= 0)
);
CREATE TABLE IF NOT EXISTS budget_events (
    event_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        INTEGER NOT NULL,
    key       TEXT    NOT NULL,
    delta     INTEGER NOT NULL CHECK (delta > 0),
    total     INTEGER NOT NULL
);
"""


class SqliteBudgetLedger:
    """Durable ledger backed by SQLite — survives restarts, aggregates replicas.

    One store per deployment (a shared file or a shared database): replicas
    pointing at the same store share one budget. ``try_charge`` is a single
    ``UPDATE … WHERE used + delta <= limit RETURNING used`` inside an
    immediate transaction, so concurrent gateways cannot overspend the limit.
    Every allowed charge is appended to ``budget_events`` (append-only trail,
    the same shape as the gateway's decision log).
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def try_charge(self, key: str, delta: int, limit: int) -> BudgetCharge:
        if delta <= 0:
            raise ValueError(f"budget delta must be positive, got {delta}")
        if delta > limit:
            # A single charge larger than the whole budget can never fit;
            # deny without creating a row (total stays 0).
            return BudgetCharge(key=key, delta=delta, allowed=False, total_after=self.used(key))
        conn = self._connect()
        try:
            with self._lock:
                conn.execute("BEGIN IMMEDIATE")
                # One atomic statement: insert the row on first use, or
                # compare-and-add when the charge fits the limit. If the
                # conflict-branch WHERE fails, no row returns and the usage
                # is unchanged (denied charges consume nothing).
                row = conn.execute(
                    "INSERT INTO budget_usage (key, used) VALUES (:key, :delta) "
                    "ON CONFLICT(key) DO UPDATE SET used = used + :delta "
                    "WHERE budget_usage.used + :delta <= :limit "
                    "RETURNING used",
                    {"delta": delta, "key": key, "limit": limit},
                ).fetchone()
                if row is None:
                    current = conn.execute("SELECT used FROM budget_usage WHERE key = :key", {"key": key}).fetchone()
                    conn.commit()
                    return BudgetCharge(key=key, delta=delta, allowed=False, total_after=current[0] if current else 0)
                total = row[0]
                conn.execute(
                    "INSERT INTO budget_events (ts, key, delta, total) VALUES (:ts, :key, :delta, :total)",
                    {"ts": int(time.time()), "key": key, "delta": delta, "total": total},
                )
                conn.commit()
                return BudgetCharge(key=key, delta=delta, allowed=True, total_after=total)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def used(self, key: str) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT used FROM budget_usage WHERE key = :key", {"key": key}).fetchone()
            return row[0] if row else 0
        finally:
            conn.close()

    def events(self) -> tuple[dict, ...]:
        """The append-only charge trail (event_id order)."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT event_id, ts, key, delta, total FROM budget_events ORDER BY event_id"
            ).fetchall()
            return tuple({"event_id": r[0], "ts": r[1], "key": r[2], "delta": r[3], "total": r[4]} for r in rows)
        finally:
            conn.close()
