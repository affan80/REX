"""The internal broker interface (ADR-0008 condition 9, issue #53).

Services use this small interface to publish and consume jobs and events. The
NATS-specific implementation lives in one module (``nats_broker.py``); the in-memory
fake (``InMemoryBroker``) is for tests. A contract test suite runs against both.

The interface enforces the three acceptance criteria of issue #53:

1. **Idempotency keys:** ``publish`` takes a ``key`` argument (the ``Nats-Msg-Id``).
   A duplicate publish with the same key is a no-op: the broker drops the second
   message and the consumer sees only one. The outbox relay (condition 5) sets
   the key to the job or event id.

2. **Non-idempotent actions never retried:** consumers receive each message at most
   once. ``MaxDeliver=1`` in the real NATS consumer; the in-memory fake delivers
   exactly once. A ``dead_letter`` method moves a failed message to the dead-letter
   queue instead of redelivering it.

3. **Versioned event schemas:** every event is an ``EventEnvelope`` with a ``type``
   that ends in ``.vN`` (the major version). The contract is in
   ``packages/contracts``; the broker validates the envelope before publishing.

Hard rules: 3 (deny by default — a consumer with no messages receives nothing),
10 (per-project isolation — subjects are scoped by project), 11 (no custom crypto —
the broker uses standard TLS, not bespoke signing).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from rex_contracts.events.event_envelope import EventEnvelope

# The subject pattern: jobs.<kind>.<project> or events.<kind.subkind>.<project>
# The kind may have multiple dot-separated parts (e.g. events.artifact.stored.<project>).
# Segments may contain hyphens: the worker kinds are `reverse-engineering` (streams.py
# declares `jobs.reverse-engineering.*`), so a subject for that kind must validate.
_SUBJECT = re.compile(r"^(jobs|events)\.([a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*)\.([0-9a-f-]{36})$")

# The dead-letter subject prefix (issue #302): one source of truth for the subject both the
# in-memory broker and the NATS broker publish failed-message references to. The NATS server
# conf's `events.dead-letter.*` permissions and the subject-authz tests pin this shape.
DEAD_LETTER_SUBJECT_PREFIX = "events.dead-letter."


def validate_subject(subject: str) -> None:
    """Raise ``ValueError`` if the subject is not ``jobs.<kind>.<project>`` or ``events.<kind>.<project>``."""
    if not _SUBJECT.match(subject):
        raise ValueError(f"subject {subject!r} must match jobs.<kind>.<project> or events.<kind>.<project>")


def validate_envelope(envelope: EventEnvelope) -> None:
    """Raise ``ValueError`` if the envelope's type is not a versioned event name (``rex.*.vN``)."""
    if not re.match(r"^rex(\.[a-z][a-z0-9_]*)+\.v[1-9][0-9]*$", envelope.type):
        raise ValueError(f"event type {envelope.type!r} must end in .vN (a major version)")


def dead_letter_record(message: Message, error: BaseException | None) -> bytes:
    """Build the dead-letter reference record (issue #267): never the payload.

    A handler failure used to re-broadcast the full raw payload to
    ``events.dead-letter.<project>`` — re-publishing malformed or attacker-controlled
    input project-wide. The record now carries only what an operator needs to find the
    message again: subject, idempotency key, error class, payload size and sha-256.
    The bytes themselves stay in the original stream (the JetStream message is retained
    until the stream limit; the record is the pointer, not a copy).
    """
    return json.dumps(
        {
            "subject": message.subject,
            "key": message.key,
            "project_id": str(message.project_id),
            "error": type(error).__name__ if error is not None else None,
            "payload_sha256": hashlib.sha256(message.payload).hexdigest(),
            "payload_size": len(message.payload),
            "occurred_at": datetime.now(tz=UTC).isoformat(),
        },
        sort_keys=True,
    ).encode("utf-8")


@dataclass(frozen=True)
class Message:
    """A message on the bus: the subject, the payload (an event envelope serialised as JSON),
    and the idempotency key (Nats-Msg-Id) that makes duplicate publishes no-ops."""

    subject: str
    payload: bytes
    key: str  # Nats-Msg-Id; a duplicate publish with the same key is a no-op
    project_id: UUID

    @classmethod
    def from_envelope(cls, subject: str, envelope: EventEnvelope) -> Message:
        """Create a message from an event envelope, using the envelope's id as the idempotency key."""
        validate_subject(subject)
        validate_envelope(envelope)
        return cls(
            subject=subject,
            payload=envelope.model_dump_json().encode("utf-8"),
            key=str(envelope.id),
            project_id=envelope.project_id,
        )


class Publisher(Protocol):
    """The publish-side interface: anything that can put a message on the bus.

    The artifacts router (and every other producer) only needs ``publish`` — both
    the real ``NatsBroker`` and the in-memory fake satisfy it. Consumers use the
    full ``Broker`` protocol below.
    """

    async def publish(self, message: Message) -> None:
        """Publish a message. A duplicate publish with the same ``key`` is a no-op."""
        ...


class Broker(Publisher, Protocol):
    """The internal broker interface (ADR-0008 condition 9).

    Services use ``publish`` to send a job or event, and ``subscribe`` to receive
    them. ``ack`` confirms processing; ``dead_letter`` moves a failed message to the
    dead-letter queue instead of redelivering it (MaxDeliver=1, condition 4).
    """

    async def publish(self, message: Message) -> None:
        """Publish a message. A duplicate publish with the same ``key`` is a no-op."""
        ...

    async def subscribe(self, subject: str) -> asyncio.Queue[Message]:
        """Subscribe to a subject pattern. Returns a queue that receives messages."""
        ...

    async def ack(self, message: Message) -> None:
        """Acknowledge that a message was processed successfully."""
        ...

    async def dead_letter(self, message: Message, reason: str) -> None:
        """Move a message to the dead-letter queue. The message is never redelivered."""
        ...


@dataclass
class InMemoryBroker:
    """An in-memory broker for tests. Implements the ``Broker`` protocol.

    - ``publish`` deduplicates by ``key``: a second publish with the same key is a no-op.
    - ``subscribe`` returns a queue; messages matching the subject pattern are enqueued.
    - ``ack`` removes the message from the pending set.
    - ``dead_letter`` moves the message to the dead-letter list; it is never redelivered.
    - Each message is delivered at most once (MaxDeliver=1, condition 4).
    """

    _subscribers: dict[str, list[asyncio.Queue[Message]]] = field(default_factory=lambda: defaultdict(list))
    _delivered_keys: set[str] = field(default_factory=set)
    _pending: set[str] = field(default_factory=set)
    _dead_letters: list[tuple[Message, str]] = field(default_factory=list)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def publish(self, message: Message) -> None:
        async with self._lock:
            if message.key in self._delivered_keys:
                # Idempotency: a duplicate publish with the same key is a no-op
                return
            self._delivered_keys.add(message.key)
            self._pending.add(message.key)
            # Deliver to all subscribers matching the subject
            for pattern, queues in self._subscribers.items():
                if _subject_matches(pattern, message.subject):
                    for queue in queues:
                        await queue.put(message)

    async def subscribe(self, subject: str) -> asyncio.Queue[Message]:
        queue: asyncio.Queue[Message] = asyncio.Queue()
        async with self._lock:
            self._subscribers[subject].append(queue)
        return queue

    async def ack(self, message: Message) -> None:
        async with self._lock:
            self._pending.discard(message.key)

    async def dead_letter(self, message: Message, reason: str) -> None:
        """Record a dead-letter *reference* (issue #267): subject, key, hashes — not the payload."""
        async with self._lock:
            self._pending.discard(message.key)
            record = Message(
                subject=f"{DEAD_LETTER_SUBJECT_PREFIX}{message.project_id}",
                payload=dead_letter_record(message, None),
                key=f"dead-{message.key}",
                project_id=message.project_id,
            )
            self._dead_letters.append((record, reason))

    @property
    def dead_letters(self) -> list[tuple[Message, str]]:
        return list(self._dead_letters)

    @property
    def pending(self) -> int:
        return len(self._pending)


def _subject_matches(pattern: str, subject: str) -> bool:
    """Match a NATS-style subject pattern (with ``>`` and ``*`` wildcards) against a subject."""
    if pattern == subject:
        return True
    if pattern.endswith(".>"):
        prefix = pattern[:-2]
        return subject.startswith(prefix + ".") or subject == prefix
    if ">" in pattern or "*" in pattern:
        # Simple wildcard matching: * matches one token, > matches the rest
        p_parts = pattern.split(".")
        s_parts = subject.split(".")
        return _wildcard_match(p_parts, s_parts)
    return False


def _wildcard_match(p_parts: list[str], s_parts: list[str]) -> bool:
    """Recursive wildcard match for NATS subject patterns."""
    if not p_parts:
        return not s_parts
    if p_parts[0] == ">":
        return True  # > matches the rest
    if not s_parts:
        return False
    if p_parts[0] == "*" or p_parts[0] == s_parts[0]:
        return _wildcard_match(p_parts[1:], s_parts[1:])
    return False


__all__ = [
    "Broker",
    "DEAD_LETTER_SUBJECT_PREFIX",
    "InMemoryBroker",
    "Message",
    "validate_envelope",
    "validate_subject",
]
