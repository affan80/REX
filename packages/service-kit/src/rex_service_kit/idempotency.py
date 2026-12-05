"""The `Idempotency-Key` interface. Storage is a decision for the services that need it; this is the contract
and an in-memory implementation for tests. Keys are scoped per project, and a key reused with a different request
is a conflict, never a silent replay."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from rex_service_kit.errors import ApiException

_KEY = re.compile(r"[A-Za-z0-9_.:\-]{1,255}")


def parse_idempotency_key(value: str | None) -> str | None:
    if value is None:
        return None
    if not _KEY.fullmatch(value):
        raise ApiException(400, "invalid_idempotency_key", "The Idempotency-Key header is not valid.")
    return value


@dataclass(frozen=True)
class Started:
    """First time this key is seen: run the operation, then call `complete`."""


@dataclass(frozen=True)
class InProgress:
    """The same request is still running."""


@dataclass(frozen=True)
class Replay:
    status_code: int
    body: bytes


@dataclass(frozen=True)
class Conflict:
    """The key was used with a different request."""


type Outcome = Started | InProgress | Replay | Conflict


class IdempotencyStore(Protocol):
    async def begin(self, scope: str, key: str, fingerprint: str) -> Outcome: ...

    async def complete(self, scope: str, key: str, status_code: int, body: bytes) -> None: ...


class InMemoryIdempotencyStore:
    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], tuple[str, tuple[int, bytes] | None]] = {}

    async def begin(self, scope: str, key: str, fingerprint: str) -> Outcome:
        entry = self._entries.get((scope, key))
        if entry is None:
            self._entries[(scope, key)] = (fingerprint, None)
            return Started()
        stored, result = entry
        if stored != fingerprint:
            return Conflict()
        return InProgress() if result is None else Replay(*result)

    async def complete(self, scope: str, key: str, status_code: int, body: bytes) -> None:
        fingerprint, _ = self._entries[(scope, key)]
        self._entries[(scope, key)] = (fingerprint, (status_code, body))
