"""The real NATS JetStream broker (ADR-0008, issue #53/#77).

Implements the publish side of the ``Broker`` interface (``Publisher``) over ``nats-py``
against the compose/lab NATS, plus its own callback-style consume API (the queue-based
``subscribe`` of the in-memory fake needs no server; a real consumer registers a handler):

- **Idempotency keys:** the envelope id becomes the ``Nats-Msg-Id``; JetStream drops
  duplicates, so a replayed publish is a no-op (condition 1 of the broker contract).
- **No redelivery:** the push consumer is created with ``MaxDeliver=1``; a failed message
  is never retried (condition 2). Handlers ack explicitly; a handler that raises moves
  the message to the dead-letter subject instead of blocking the stream.
- **Versioned events:** every payload is an ``EventEnvelope`` (``rex.*.vN``), validated by
  ``Message.from_envelope`` on publish and re-validated on receive.

Streams: one REX stream covers ``jobs.>`` and ``events.>`` — the kind may be multi-part
(``events.artifact.stored.<project>``), which ``*`` wildcards (one token) cannot reach. Storage is file-based in the compose/lab server config.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Awaitable, Callable
from uuid import UUID

import nats
from nats.aio.client import Client as NatsClient
from nats.js import JetStreamContext
from nats.js.api import ConsumerConfig, StorageType, StreamConfig
from rex_contracts.events.event_envelope import EventEnvelope

from rex_service_kit.broker import Message, validate_envelope, validate_subject

REX_STREAM = "REX"
REX_STREAM_SUBJECTS = ["jobs.>", "events.>"]  # `>`: the kind is multi-part, `*` reaches one token only
DEAD_LETTER_SUFFIX = ".dead-letter"


class NatsBroker:
    """The real broker: publish with idempotency keys, at-most-once consume."""

    def __init__(self, url: str, user: str, password: str, *, connect_timeout: float = 10.0) -> None:
        self._url = url
        self._user = user
        self._password = password
        self._connect_timeout = connect_timeout
        self._nc: NatsClient | None = None
        self._js: JetStreamContext | None = None
        self._handlers: dict[str, list[Callable[[Message], Awaitable[None]]]] = defaultdict(list)

    async def connect(self) -> JetStreamContext:
        """Connect and make sure the REX stream exists; returns the JetStream context."""
        if self._js is None:
            self._nc = await nats.connect(
                servers=[self._url],
                user=self._user,
                password=self._password,
                connect_timeout=self._connect_timeout,
            )
            self._js = self._nc.jetstream()
            try:
                await self._js.stream_info(REX_STREAM)
            except Exception:  # noqa: BLE001 - nats-py raises several types for "not found"
                await self._js.add_stream(
                    StreamConfig(
                        name=REX_STREAM,
                        subjects=REX_STREAM_SUBJECTS,
                        storage=StorageType.FILE,
                        max_msgs=100_000,
                    )
                )
        return self._js

    async def close(self) -> None:
        if self._nc is not None:
            await self._nc.drain()
            self._nc = None
            self._js = None

    async def _ensure_connected(self) -> JetStreamContext:
        """Connect on first use (the uvicorn factory runs before the loop exists)."""
        if self._js is None:
            return await self.connect()
        return self._js

    async def publish(self, message: Message) -> None:
        """Publish one message; a duplicate key is a no-op on the server side."""
        js = await self._ensure_connected()
        await js.publish(
            message.subject,
            message.payload,
            headers={"Nats-Msg-Id": message.key},
        )

    async def subscribe(self, subject: str, handler: Callable[[Message], Awaitable[None]]) -> None:
        """Subscribe with an async handler; each delivered message is handled exactly once."""
        js = await self._ensure_connected()
        validate_subject(subject)
        self._handlers[subject].append(handler)

        async def on_message(raw) -> None:  # noqa: ANN001 - nats-py message type
            message = _message_from_raw(raw)
            for candidate in list(self._handlers[subject]):
                try:
                    await candidate(message)
                except Exception:  # noqa: BLE001 - a handler failure must never redeliver (condition 2)
                    await self._dead_letter(message)
                    return
            await raw.ack()

        durable = f"rex-{subject.replace('.', '-').replace('*', 'star').replace('>', 'gt')}"
        # MaxDeliver=1 lives in the ConsumerConfig (condition 2: no redelivery), not a subscribe kwarg.
        await js.subscribe(
            subject,
            cb=on_message,
            durable=durable,
            manual_ack=True,
            config=ConsumerConfig(durable_name=durable, max_deliver=1),
            flow_control=False,
        )

    async def _dead_letter(self, message: Message) -> None:
        """Move a failed message aside (condition 2: non-idempotent actions never retried)."""
        if self._js is None:
            return
        try:
            await self._js.publish(
                f"events.dead-letter.{message.project_id}",
                json.dumps(
                    {
                        "subject": message.subject,
                        "key": message.key,
                        "payload": message.payload.decode("utf-8", errors="replace"),
                    }
                ).encode(),
            )
        except Exception:  # noqa: BLE001 - dead-lettering is best effort
            pass


def _message_from_raw(raw) -> Message:  # noqa: ANN001 - nats-py message type
    """Rebuild a Message from a NATS delivery, re-validating the envelope."""
    envelope = EventEnvelope.model_validate_json(raw.data)
    validate_envelope(envelope)
    project_id = envelope.project_id
    if not isinstance(project_id, UUID):
        project_id = UUID(str(project_id))
    return Message(
        subject=raw.subject,
        payload=raw.data,
        key=str(envelope.id),
        project_id=project_id,
    )


def _matches(pattern: str, subject: str) -> bool:
    """NATS wildcard match for a single pattern token sequence."""
    pattern_parts = pattern.split(".")
    subject_parts = subject.split(".")
    i = 0
    for i, token in enumerate(pattern_parts):
        if token == ">":
            return True
        if i >= len(subject_parts):
            return False
        if token != "*" and token != subject_parts[i]:
            return False
    return len(pattern_parts) == len(subject_parts)


__all__ = ["DEAD_LETTER_SUFFIX", "NatsBroker", "REX_STREAM"]
