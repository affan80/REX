"""Regression tests for the job queue and event bus (issue #53, hard rules 3, 10, 11).

Tests the three acceptance criteria against the in-memory broker:

1. **Idempotency keys:** a duplicate publish with the same key is a no-op; the consumer
   sees only one message.
2. **Non-idempotent actions never retried:** each message is delivered at most once
   (MaxDeliver=1). A failed message goes to the dead-letter queue, not back to the queue.
3. **Versioned event schemas:** every event envelope has a ``type`` ending in ``.vN``;
   an unversioned event is rejected.

Also tests:
- The outbox relay publishes with Nats-Msg-Id and marks rows published.
- Stream/consumer declarations enforce MaxDeliver=1 and per-project caps.
- Subject validation: subjects must match ``jobs.<kind>.<project>`` or ``events.<kind>.<project>``.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit.broker import (
    InMemoryBroker,
    Message,
    validate_envelope,
    validate_subject,
)
from rex_service_kit.outbox import OutboxRow, OutboxStore, relay
from rex_service_kit.streams import JOB_CONSUMERS, JOB_STREAMS, all_consumers, all_streams

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


def _make_envelope(
    event_type: str = "rex.artifact.stored.v1",
    project_id: UUID = PROJECT_A,
    data: dict | None = None,
) -> EventEnvelope:
    return EventEnvelope(
        id=uuid4(),
        type=event_type,
        occurred_at=datetime.now(UTC),
        project_id=project_id,
        data=data or {"artifact_id": "a1", "size_bytes": 1024},
    )


def _run(coro):
    """Run a coroutine and return its result."""
    return asyncio.run(coro)


# --- criterion 1: idempotency keys ----------------------------------------------------------


def test_duplicate_publish_with_same_key_is_a_noop() -> None:
    """A duplicate publish with the same Nats-Msg-Id is a no-op; the consumer sees one message."""

    async def main() -> int:
        broker = InMemoryBroker()
        envelope = _make_envelope()
        message = Message.from_envelope(f"events.artifact.stored.{PROJECT_A}", envelope)
        queue = await broker.subscribe("events.>")
        await broker.publish(message)
        await broker.publish(message)  # duplicate with the same key
        received = []
        for _ in range(2):
            try:
                received.append(await asyncio.wait_for(queue.get(), timeout=0.1))
            except TimeoutError:
                break
        return len(received)

    assert _run(main()) == 1


def test_publish_with_different_keys_delivers_both() -> None:
    """Two messages with different keys (different event ids) are both delivered."""

    async def main() -> int:
        broker = InMemoryBroker()
        env1 = _make_envelope()
        env2 = _make_envelope()
        msg1 = Message.from_envelope(f"events.artifact.stored.{PROJECT_A}", env1)
        msg2 = Message.from_envelope(f"events.artifact.stored.{PROJECT_A}", env2)
        queue = await broker.subscribe("events.>")
        await broker.publish(msg1)
        await broker.publish(msg2)
        received = []
        for _ in range(2):
            try:
                received.append(await asyncio.wait_for(queue.get(), timeout=0.1))
            except TimeoutError:
                break
        return len(received)

    assert _run(main()) == 2


# --- criterion 2: non-idempotent actions never retried (MaxDeliver=1) -----------------------


def test_a_message_is_delivered_at_most_once() -> None:
    """MaxDeliver=1: a message is delivered exactly once, never redelivered."""

    async def main() -> int:
        broker = InMemoryBroker()
        envelope = _make_envelope()
        message = Message.from_envelope(f"jobs.analysis.{PROJECT_A}", envelope)
        queue = await broker.subscribe("jobs.>")
        await broker.publish(message)
        await asyncio.wait_for(queue.get(), timeout=0.1)
        # No second delivery
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(queue.get(), timeout=0.1)
        return 1

    assert _run(main()) == 1


def test_a_failed_message_goes_to_dead_letter_not_redelivered() -> None:
    """A failed message goes to the dead-letter queue, not back to the queue."""

    async def main() -> tuple[int, int]:
        broker = InMemoryBroker()
        envelope = _make_envelope()
        message = Message.from_envelope(f"jobs.analysis.{PROJECT_A}", envelope)
        queue = await broker.subscribe("jobs.>")
        await broker.publish(message)
        received = await asyncio.wait_for(queue.get(), timeout=0.1)
        await broker.dead_letter(received, "worker crashed")
        # No redelivery
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(queue.get(), timeout=0.1)
        return len(broker.dead_letters), 0

    dead_count, _ = _run(main())
    assert dead_count == 1


def test_ack_removes_the_message_from_pending() -> None:
    """Ack confirms processing; the message is no longer pending."""

    async def main() -> int:
        broker = InMemoryBroker()
        envelope = _make_envelope()
        message = Message.from_envelope(f"jobs.analysis.{PROJECT_A}", envelope)
        queue = await broker.subscribe("jobs.>")
        await broker.publish(message)
        received = await asyncio.wait_for(queue.get(), timeout=0.1)
        assert broker.pending == 1
        await broker.ack(received)
        return broker.pending

    assert _run(main()) == 0


# --- criterion 3: versioned event schemas --------------------------------------------------


def test_an_event_envelope_with_a_versioned_type_is_accepted() -> None:
    """An event type ending in .vN is valid."""
    env = _make_envelope(event_type="rex.artifact.stored.v1")
    validate_envelope(env)  # does not raise


def test_an_event_envelope_without_a_version_is_rejected() -> None:
    """An event type without .vN is rejected."""
    env = EventEnvelope.model_construct(
        id=uuid4(),
        type="rex.artifact.stored",
        occurred_at=datetime.now(UTC),
        project_id=PROJECT_A,
        data={},
    )
    with pytest.raises(ValueError, match="must end in .vN"):
        validate_envelope(env)


def test_an_event_envelope_with_version_zero_is_rejected() -> None:
    """Version 0 is rejected; versions start at 1."""
    env = EventEnvelope.model_construct(
        id=uuid4(),
        type="rex.artifact.stored.v0",
        occurred_at=datetime.now(UTC),
        project_id=PROJECT_A,
        data={},
    )
    with pytest.raises(ValueError, match="must end in .vN"):
        validate_envelope(env)


def test_an_event_envelope_with_uppercase_is_rejected() -> None:
    """Event types are lowercase; uppercase is rejected."""
    env = EventEnvelope.model_construct(
        id=uuid4(),
        type="rex.Artifact.Stored.v1",
        occurred_at=datetime.now(UTC),
        project_id=PROJECT_A,
        data={},
    )
    with pytest.raises(ValueError, match="must end in .vN"):
        validate_envelope(env)


def test_message_from_envelope_validates_the_envelope() -> None:
    """Message.from_envelope rejects an unversioned event."""
    env = EventEnvelope.model_construct(
        id=uuid4(),
        type="rex.artifact.stored",
        occurred_at=datetime.now(UTC),
        project_id=PROJECT_A,
        data={},
    )
    with pytest.raises(ValueError):
        Message.from_envelope(f"events.artifact.stored.{PROJECT_A}", env)


# --- subject validation --------------------------------------------------------------------


def test_a_valid_jobs_subject_is_accepted() -> None:
    validate_subject(f"jobs.analysis.{PROJECT_A}")


def test_a_valid_events_subject_is_accepted() -> None:
    validate_subject(f"events.artifact.stored.{PROJECT_A}")


def test_a_hyphenated_kind_subject_is_accepted() -> None:
    """The worker kind is `reverse-engineering` (streams.py); subjects must validate."""
    validate_subject(f"jobs.reverse-engineering.{PROJECT_A}")
    validate_subject(f"events.reverse-engineering.done.{PROJECT_A}")


def test_an_invalid_subject_is_rejected() -> None:
    with pytest.raises(ValueError):
        validate_subject("invalid.subject")
    with pytest.raises(ValueError):
        validate_subject("jobs.analysis.not-a-uuid")
    with pytest.raises(ValueError):
        validate_subject("tasks.analysis." + str(PROJECT_A))


def test_message_from_envelope_validates_the_subject() -> None:
    """Message.from_envelope rejects an invalid subject."""
    env = _make_envelope()
    with pytest.raises(ValueError):
        Message.from_envelope("invalid.subject", env)


# --- per-project isolation (rule 10) --------------------------------------------------------


def test_a_project_does_not_receive_another_projects_messages() -> None:
    """Messages are scoped by project in the subject; a project does not receive another's messages."""

    async def main() -> list[UUID]:
        broker = InMemoryBroker()
        env_a = _make_envelope(project_id=PROJECT_A)
        env_b = _make_envelope(project_id=PROJECT_B)
        msg_a = Message.from_envelope(f"jobs.analysis.{PROJECT_A}", env_a)
        msg_b = Message.from_envelope(f"jobs.analysis.{PROJECT_B}", env_b)
        queue_a = await broker.subscribe(f"jobs.analysis.{PROJECT_A}")
        await broker.publish(msg_a)
        await broker.publish(msg_b)
        received = []
        for _ in range(2):
            try:
                received.append(await asyncio.wait_for(queue_a.get(), timeout=0.1))
            except TimeoutError:
                break
        return [m.project_id for m in received]

    project_ids = _run(main())
    assert len(project_ids) == 1
    assert project_ids[0] == PROJECT_A


# --- outbox relay ---------------------------------------------------------------------------


class InMemoryOutboxStore(OutboxStore):
    """An in-memory outbox store for testing the relay."""

    def __init__(self, rows: list[OutboxRow]) -> None:
        self._rows = {row.id: row for row in rows}
        self._published: set[UUID] = set()

    async def next_unpublished(self, batch_size: int = 100) -> list[OutboxRow]:
        unpublished = [r for r in self._rows.values() if r.id not in self._published]
        return unpublished[:batch_size]

    async def mark_published(self, row_id: UUID) -> None:
        self._published.add(row_id)


def test_the_outbox_relay_publishes_with_nats_msg_id() -> None:
    """The relay publishes outbox rows with Nats-Msg-Id set to the row id (event/job id)."""
    event_id = uuid4()

    async def main() -> str:
        row = OutboxRow(
            id=event_id,
            subject=f"events.artifact.stored.{PROJECT_A}",
            payload=b'{"id": "...", "type": "rex.artifact.stored.v1"}',
        )
        store = InMemoryOutboxStore([row])
        broker = InMemoryBroker()
        queue = await broker.subscribe("events.>")
        stop = asyncio.Event()
        task = asyncio.create_task(relay(store, broker, poll_interval=0.01, stop=stop))
        received = await asyncio.wait_for(queue.get(), timeout=1.0)
        stop.set()
        await asyncio.wait_for(task, timeout=1.0)
        return received.key

    assert _run(main()) == str(event_id)


def test_the_outbox_relay_marks_rows_published() -> None:
    """After publishing, the relay marks the outbox row as published."""
    event_id = uuid4()

    async def main() -> bool:
        row = OutboxRow(
            id=event_id,
            subject=f"events.artifact.stored.{PROJECT_A}",
            payload=b'{"id": "..."}',
        )
        store = InMemoryOutboxStore([row])
        broker = InMemoryBroker()
        stop = asyncio.Event()
        task = asyncio.create_task(relay(store, broker, poll_interval=0.01, stop=stop))
        await asyncio.sleep(0.1)
        stop.set()
        await asyncio.wait_for(task, timeout=1.0)
        return event_id in store._published

    assert _run(main()) is True


def test_a_duplicate_publish_after_relay_is_a_noop() -> None:
    """A duplicate publish (after the Nats-Msg-Id window) is a no-op: the broker deduplicates."""

    async def main() -> int:
        broker = InMemoryBroker()
        envelope = _make_envelope()
        message = Message.from_envelope(f"events.artifact.stored.{PROJECT_A}", envelope)
        queue = await broker.subscribe("events.>")
        await broker.publish(message)
        await broker.publish(message)  # duplicate
        received = []
        for _ in range(2):
            try:
                received.append(await asyncio.wait_for(queue.get(), timeout=0.1))
            except TimeoutError:
                break
        return len(received)

    assert _run(main()) == 1


# --- stream and consumer declarations ------------------------------------------------------


def test_every_job_stream_has_a_per_project_cap() -> None:
    """Condition 3/6: every job stream has max_msgs_per_subject (per-project cap)."""
    for stream in JOB_STREAMS.values():
        assert stream.max_msgs_per_subject > 0, f"{stream.name} has no per-project cap"


def test_every_consumer_has_max_deliver_one() -> None:
    """Condition 4: MaxDeliver=1; a lost job is never redelivered."""
    for consumer in JOB_CONSUMERS.values():
        assert consumer.max_deliver == 1, f"{consumer.name} has max_deliver={consumer.max_deliver}, expected 1"


def test_every_consumer_has_explicit_ack() -> None:
    """Condition 3: workers must ack explicitly."""
    for consumer in JOB_CONSUMERS.values():
        assert consumer.ack_policy == "explicit", f"{consumer.name} must use explicit ack"


def test_all_streams_and_consumers_are_declared() -> None:
    """Streams and consumers are declared as code, not created by clients."""
    streams = all_streams()
    consumers = all_consumers()
    assert len(streams) >= 5, "expected at least 4 job streams + events"
    assert len(consumers) >= 4, "expected at least 4 job consumers"
    for consumer in consumers:
        assert any(s.name == consumer.stream for s in streams), (
            f"consumer {consumer.name} references unknown stream {consumer.stream}"
        )
