"""Replay of a `rex.artifact.stored.v1` event must not re-run the slice (issue #263).

The assessment proved a replay is exploitable end to end: anyone holding the broker
credential can re-publish the same artifact-stored envelope with a fresh envelope id,
and the scheduler would re-run the whole analysis under a new permit and sign a second
evidence row for the same artifact. The fix: per-artifact idempotency in the runner
(keyed on project + sha256), backed at rest by the UNIQUE `api.evidence.permit_jti`
(migration 0007) — one permit, one evidence row, ever.
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit.broker import InMemoryBroker, Message
from rex_service_kit.evidence import EvidenceSigner
from rex_service_kit.permits import generate_signing_key

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "repo"))

from rex_scheduler.pipelines import load_pipelines  # noqa: E402
from rex_scheduler.runner import SANDBOX_ARGV, SkeletonRunner  # noqa: E402
from rex_worker_runtime.worker import WorkerRuntime  # noqa: E402
from test_walking_skeleton_glue import (  # noqa: E402 - reuse the walking-skeleton fakes
    _FAKE_ARTIFACTS,
    ELF,
    _StageLauncher,
    _stored_message,
)


def _runner(work_root: Path, launcher) -> SkeletonRunner:
    from rex_service_kit.permits import public_key_to_verifier_key

    signing_key = generate_signing_key()
    pipelines = load_pipelines(
        REPO / "services" / "scheduler" / "pipelines",
        worker_kinds=frozenset({"analysis", "dynamic", "reverse-engineering", "validation"}),
        known_tools=frozenset(SANDBOX_ARGV),  # the runner's dispatch registry (issue #268)
    )
    return SkeletonRunner(
        WorkerRuntime(
            launcher=launcher,
            verifier_keys=[public_key_to_verifier_key(signing_key)],
            broker=InMemoryBroker(),
            image="fake@sha256:" + "ab" * 32,
            allow_dev=True,
        ),
        signing_key,
        [public_key_to_verifier_key(signing_key)],
        pipelines,
        EvidenceSigner.generate(),
        work_root=work_root,
        artifact_fetcher=lambda key: _FAKE_ARTIFACTS[key],
        allow_dev=True,
    )


def test_a_replayed_stored_event_is_not_reanalyzed(tmp_path: Path) -> None:
    """The same (project, sha256) delivered twice runs the slice once."""
    launcher = _StageLauncher("elf")
    runner = _runner(tmp_path, launcher)
    _FAKE_ARTIFACTS["projects/a/elf"] = ELF
    sha = hashlib.sha256(ELF).hexdigest()
    message = _stored_message("projects/a/elf", sha)

    first = asyncio.run(runner.handle_artifact_stored(message))
    assert first, "the first delivery must run the slice"

    replay = Message(
        subject=message.subject,
        payload=EventEnvelope.model_validate_json(message.payload).model_copy(update={"id": uuid4()}).model_dump_json(),
        key=str(uuid4()),  # a fresh envelope id: the broker's Nats-Msg-Id dedupe does not catch it
        project_id=message.project_id,
    )
    second = asyncio.run(runner.handle_artifact_stored(replay))
    assert second == [], "a replayed stored event must not produce evidence"
    assert len(launcher.specs) == 1, "the replay must not launch any sandbox job"


def test_a_different_artifact_still_runs_after_a_replay_was_dropped(tmp_path: Path) -> None:
    """Idempotency is per artifact, not per runner: a new artifact is analyzed."""
    launcher = _StageLauncher("elf")
    runner = _runner(tmp_path, launcher)
    _FAKE_ARTIFACTS["projects/a/elf"] = ELF
    other = b"\x7fELF" + b"different bytes" * 4
    _FAKE_ARTIFACTS["projects/a/elf2"] = other
    first = asyncio.run(
        runner.handle_artifact_stored(_stored_message("projects/a/elf", hashlib.sha256(ELF).hexdigest()))
    )
    second = asyncio.run(
        runner.handle_artifact_stored(_stored_message("projects/a/elf2", hashlib.sha256(other).hexdigest()))
    )
    assert first and second, "each distinct artifact is analyzed once"
    assert len(launcher.specs) == 2


def test_every_stage_run_gets_its_own_jti(tmp_path: Path) -> None:
    """One permit = one evidence row: the jtis across a slice are unique (#263)."""
    launcher = _StageLauncher("zip")
    runner = _runner(tmp_path, launcher)
    zip_bytes = b"PK\x03\x04" + b"benign zip" * 4
    _FAKE_ARTIFACTS["projects/a/zip"] = zip_bytes
    rows = asyncio.run(
        runner.handle_artifact_stored(_stored_message("projects/a/zip", hashlib.sha256(zip_bytes).hexdigest()))
    )
    assert len(rows) >= 2
    assert len({row.permit_jti for row in rows}) == len(rows)


@pytest.mark.parametrize("module", ["database/migrations/api/0007_permit_jti_unique.up.sql"])
def test_the_unique_index_migration_exists(module: str) -> None:
    text = (REPO / module).read_text(encoding="utf-8")
    assert "UNIQUE INDEX" in text and "permit_jti" in text
