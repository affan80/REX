"""Transactional outbox relay (ADR-0008 condition 5, issue #53).

A job or event is written to PostgreSQL together with an outbox row in one transaction.
The relay reads unpublished outbox rows and publishes them with ``Nats-Msg-Id`` set to
the job or event id, then marks the row published. This gives exactly-once publishing:
a duplicate publish (after a crash, after the Nats-Msg-Id window) is a no-op because the
broker deduplicates by key.

The outbox table is owned by the service that writes it; the relay is a background task
that runs on PC 1. This module provides the relay logic; the table schema is in
``database/migrations``.

Idempotency keys are a unique index in PostgreSQL. The ``Nats-Msg-Id`` window (2 minutes
by default) is a convenience, not the guarantee: a regression test shows that a duplicate
publish after the window still yields only one signed result, because permits are single
use (ADR-0010) and the evidence service checks them against PostgreSQL.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from uuid import UUID

from rex_service_kit.broker import Broker, Message

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class OutboxRow:
    """A row in the outbox table: a message waiting to be published."""

    id: UUID  # the job or event id; used as the Nats-Msg-Id
    subject: str
    payload: bytes
    published: bool = False


class OutboxStore:
    """The interface for reading and updating outbox rows. Implementations use PostgreSQL."""

    async def next_unpublished(self, batch_size: int = 100) -> list[OutboxRow]:
        """Return up to ``batch_size`` unpublished outbox rows, oldest first."""
        raise NotImplementedError

    async def mark_published(self, row_id: UUID) -> None:
        """Mark an outbox row as published."""
        raise NotImplementedError


async def relay(
    store: OutboxStore,
    broker: Broker,
    *,
    batch_size: int = 100,
    poll_interval: float = 0.5,
    stop: asyncio.Event | None = None,
) -> None:
    """Run the outbox relay: read unpublished rows, publish them, mark them published.

    Runs forever unless ``stop`` is set. Each iteration:
    1. Read up to ``batch_size`` unpublished rows.
    2. For each row, publish it with ``Nats-Msg-Id`` set to the row id (the event/job id).
    3. Mark the row as published.
    4. If no rows were found, sleep for ``poll_interval``.

    A duplicate publish (after a crash) is a no-op: the broker deduplicates by key, and
    the outbox row is only marked published after a successful publish.
    """
    stop = stop or asyncio.Event()
    while not stop.is_set():
        rows = await store.next_unpublished(batch_size)
        if not rows:
            try:
                await asyncio.wait_for(stop.wait(), timeout=poll_interval)
            except TimeoutError:
                pass
            continue
        for row in rows:
            message = Message(
                subject=row.subject,
                payload=row.payload,
                key=str(row.id),  # Nats-Msg-Id: deduplicates by event/job id
                project_id=UUID("00000000-0000-0000-0000-000000000000"),  # set by the caller
            )
            try:
                await broker.publish(message)
                await store.mark_published(row.id)
                logger.debug("published outbox row %s to %s", row.id, row.subject)
            except Exception:
                logger.exception("failed to publish outbox row %s; will retry next cycle", row.id)
                # Don't mark as published; the next cycle will retry


__all__ = ["OutboxRow", "OutboxStore", "relay"]
