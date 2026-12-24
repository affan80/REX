"""Broker hardening from the assessment (#267): no payload echo, subject permissions.

Two findings:

- **Dead-letter echo**: a handler failure pushed the *full raw payload* to
  ``events.dead-letter.<project>`` — re-broadcasting malformed/attacker-controlled
  input project-wide. The dead-letter record now carries only a reference: subject,
  idempotency key, error class, payload sha-256 and size.
- **Subject authorization**: the shared ``rex`` credential had no permissions block,
  so any holder could publish/subscribe every project's subjects. The NATS configs
  now declare per-service users (api / scheduler / worker) with least-privilege
  publish/subscribe allow-lists; no user may touch ``$SYS``, cluster subjects or
  bare ``>``. (Per-project accounts + nkeys/mTLS stay the follow-up, per ADR-0008.)
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit.broker import DEAD_LETTER_SUBJECT_PREFIX, InMemoryBroker, Message
from rex_service_kit.nats_broker import dead_letter_record

REPO_BASE = Path(__file__).resolve().parents[2]
COMPOSE_NATS = REPO_BASE / "infrastructure" / "compose" / "nats" / "nats.conf"
K3S_NATS = REPO_BASE / "infrastructure" / "k3s" / "rex-control" / "nats.yaml"

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


def _stored_message(project: UUID = PROJECT_A) -> Message:
    envelope = EventEnvelope(
        id=uuid4(),
        type="rex.artifact.stored.v1",
        occurred_at=datetime.now(tz=UTC),
        project_id=project,
        data={"sha256": "a" * 64, "storage_key": "projects/x/attacker-controlled"},
    )
    return Message(
        subject=f"events.artifact.stored.{project}",
        payload=envelope.model_dump_json().encode(),
        key=str(uuid4()),
        project_id=project,
    )


# --- the dead-letter record is a reference, never a re-broadcast -----------------------------


def test_the_dead_letter_record_never_carries_the_payload() -> None:
    message = _stored_message()
    record = json.loads(dead_letter_record(message, RuntimeError("boom")))
    assert record["subject"] == message.subject
    assert record["key"] == message.key
    assert record["error"] == "RuntimeError"
    assert record["payload_sha256"] == hashlib.sha256(message.payload).hexdigest()
    assert record["payload_size"] == len(message.payload)
    # the payload itself, decoded or raw, never re-enters the bus
    assert "attacker-controlled" not in json.dumps(record)
    assert "payload" not in record


def test_the_dead_letter_record_survives_a_non_utf8_payload() -> None:
    message = Message(
        subject=f"events.result.{PROJECT_B}", payload=b"\xff\xfe-not-utf8", key=str(uuid4()), project_id=PROJECT_B
    )
    parsed = json.loads(dead_letter_record(message, None))
    assert parsed["payload_size"] == len(b"\xff\xfe-not-utf8")
    assert hashlib.sha256(b"\xff\xfe-not-utf8").hexdigest() == parsed["payload_sha256"]


def test_the_in_memory_broker_mirrors_the_kernel_behavior() -> None:
    broker = InMemoryBroker()
    message = _stored_message()
    import asyncio

    asyncio.run(broker.dead_letter(message, "handler failed"))
    assert broker._dead_letters, "the dead letter is recorded"
    recorded, error = broker._dead_letters[0]
    assert recorded.subject == f"{DEAD_LETTER_SUBJECT_PREFIX}{message.project_id}"
    assert b"attacker-controlled" not in recorded.payload
    parsed = json.loads(recorded.payload)
    assert parsed["payload_sha256"] == hashlib.sha256(message.payload).hexdigest()
    assert error == "handler failed"


def test_both_brokers_compose_the_dead_letter_subject_from_one_shared_prefix() -> None:
    """Issue #302: the subject is built from DEAD_LETTER_SUBJECT_PREFIX, not two literals."""
    assert DEAD_LETTER_SUBJECT_PREFIX == "events.dead-letter."

    import asyncio

    from rex_service_kit.nats_broker import NatsBroker

    published: list[tuple[str, bytes]] = []

    class _FakeJs:
        async def publish(self, subject: str, payload: bytes) -> None:
            published.append((subject, payload))

    broker = NatsBroker("nats://127.0.0.1:4222", "u", "p")
    broker._js = _FakeJs()  # type: ignore[assignment]
    message = _stored_message()
    asyncio.run(broker._dead_letter(message))

    assert published, "the NATS broker dead-lettered the failed message"
    assert published[0][0] == f"{DEAD_LETTER_SUBJECT_PREFIX}{message.project_id}"
    # and the in-memory side agrees with the same constant
    memory = InMemoryBroker()
    asyncio.run(memory.dead_letter(message, "x"))
    assert memory._dead_letters[0][0].subject == published[0][0]


# --- the NATS configs declare least-privilege service users ----------------------------------

PER_SERVICE_USERS = ("rex-api", "rex-scheduler", "rex-worker")

# The subject matrix: what each service role may publish / subscribe (issue #267).
# Issue #297: every user that SUBSCRIBES also acks its JetStream deliveries by
# publishing to the consumer's reply subject, `$JS.ACK.<stream>.<consumer>...` — the
# ack right is scoped to the REX stream (never bare `$JS.ACK.>`), which is not covered
# by `$JS.API.>` (ACK and API are different subject tokens).
ACK_SUBJECT = "$JS.ACK.REX.>"
SUBJECT_MATRIX = {
    "rex-api": {"publish": ["events.artifact.stored.*", "events.dead-letter.*"], "subscribe": []},
    "rex-scheduler": {
        "publish": ["jobs.*.*", "events.evidence.recorded.*", ACK_SUBJECT],
        "subscribe": ["events.artifact.stored.*", "events.dead-letter.*"],
    },
    "rex-worker": {
        "publish": ["events.result.*", ACK_SUBJECT],
        "subscribe": [
            "jobs.analysis.*",
            "jobs.dynamic.*",
            "jobs.reverse-engineering.*",
            "jobs.validation.*",
        ],
    },
}

# Nothing may publish or subscribe these: cluster control, system events, everything.
FORBIDDEN_SUBJECTS = (">", "$SYS.>", "$JS.SYS.>")


def _extract_users_block(text: str) -> str:
    start = text.find("users: [")
    assert start > 0, "the config must declare a users list"
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "[":
            depth += 1
        elif text[index] == "]":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    raise AssertionError("unbalanced users block")


def _users_in(text: str) -> dict[str, str]:
    """Map user name -> the slice of the users block that is that user's entry.

    Entries are delimited by the next ``user: <name>`` marker, not by brace layout:
    the two configs indent differently, and a too-wide slice would leak one user's
    subjects into another's assertions (issue #297's negative assertions caught it).
    """
    block = _extract_users_block(text)
    marks: list[tuple[int, str]] = []
    for name in PER_SERVICE_USERS + ("rex",):
        # `user: rex` must not match `user: rex-api` (the operator's name is a prefix
        # of the service users'): the marker must end the token.
        found = re.search(rf"user: {re.escape(name)}(?![\w-])", block)
        if found is not None:
            marks.append((found.start(), name))
    marks.sort(key=lambda mark: mark[0])
    entries: dict[str, str] = {}
    for index, (start, name) in enumerate(marks):
        end = marks[index + 1][0] if index + 1 < len(marks) else len(block)
        entries[name] = block[start:end]
    return entries


@pytest.mark.parametrize("config_path", [COMPOSE_NATS, K3S_NATS], ids=lambda p: p.parent.parent.parent.name)
def test_every_service_user_declares_permissions(config_path) -> None:  # noqa: ANN001
    users = _users_in(config_path.read_text(encoding="utf-8"))
    for name in (*PER_SERVICE_USERS, "rex"):
        assert name in users, f"{config_path.name}: the {name} user is missing"
        assert "permissions:" in users[name], f"{config_path.name}: {name} has no permissions block"


@pytest.mark.parametrize("config_path", [COMPOSE_NATS, K3S_NATS], ids=lambda p: p.parent.parent.parent.name)
def test_no_user_may_touch_cluster_subjects_or_everything(config_path) -> None:  # noqa: ANN001
    text = config_path.read_text(encoding="utf-8")
    # strip comment lines: they may *document* what is forbidden
    body = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#") and "#" not in line.split('"')[0]
    )
    block = _extract_users_block(body)
    for forbidden in FORBIDDEN_SUBJECTS:
        assert f'"{forbidden}"' not in block, f"{config_path.name}: {forbidden} must never be allowed"


@pytest.mark.parametrize("config_path", [COMPOSE_NATS, K3S_NATS], ids=lambda p: p.parent.parent.parent.name)
def test_the_service_permission_matrix_matches_the_broker_usage(config_path) -> None:  # noqa: ANN001
    users = _users_in(config_path.read_text(encoding="utf-8"))
    for name, rights in SUBJECT_MATRIX.items():
        entry = users[name]
        for subject in rights["publish"]:
            assert f'"{subject}"' in entry, f"{config_path.name}: {name} must publish {subject}"
        for subject in rights["subscribe"]:
            assert f'"{subject}"' in entry, f"{config_path.name}: {name} must subscribe {subject}"


@pytest.mark.parametrize("config_path", [COMPOSE_NATS, K3S_NATS], ids=lambda p: p.parent.parent.parent.name)
def test_every_subscribing_user_may_ack_its_jetstream_deliveries(config_path) -> None:  # noqa: ANN001
    """Issue #297: a JetStream delivery is acknowledged by publishing to the consumer's
    reply subject, ``$JS.ACK.<stream>.<consumer>...``. ``$JS.API.>`` does not cover it
    (ACK is a different token from API), so without the scoped ack right the server
    denies every ack and the durable consumer never advances. Every user that
    subscribes (the operator harness included) needs ``$JS.ACK.REX.>``; rex-api
    subscribes nothing and stays ack-free."""
    users = _users_in(config_path.read_text(encoding="utf-8"))
    for name in (*PER_SERVICE_USERS, "rex"):
        entry = users[name]
        subscribes = "subscribe:" in entry and "subscribe: []" not in entry
        has_ack = f'"{ACK_SUBJECT}"' in entry
        if subscribes:
            assert has_ack, f"{config_path.name}: {name} subscribes, so it must be able to ack ({ACK_SUBJECT})"
        else:
            assert not has_ack, f"{config_path.name}: {name} subscribes nothing and must not get the ack right"


@pytest.mark.parametrize("config_path", [COMPOSE_NATS, K3S_NATS], ids=lambda p: p.parent.parent.parent.name)
def test_the_ack_right_is_scoped_to_the_rex_stream(config_path) -> None:  # noqa: ANN001
    """The ack grant must never widen to every stream ($JS.ACK.>), and never to the
    whole JetStream reply space ($JS.>): it names the REX stream and nothing else."""
    text = config_path.read_text(encoding="utf-8")
    block = _extract_users_block(text)
    assert f'"{ACK_SUBJECT}"' in block, f"{config_path.name}: the scoped ack subject must be present"
    for too_wide in ("$JS.ACK.>", "$JS.>"):
        assert f'"{too_wide}"' not in block, f"{config_path.name}: {too_wide} must never be allowed"


def test_the_compose_and_k3s_configs_agree_on_the_user_set() -> None:
    compose = set(_users_in(COMPOSE_NATS.read_text(encoding="utf-8")))
    k3s = set(_users_in(K3S_NATS.read_text(encoding="utf-8")))
    assert compose == k3s, "both deployments must declare the same service users"
