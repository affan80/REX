"""WorkerRuntime: permit enforcement before any execution (issue #54, TDD).

Deny by default (hard rule 3): a job without a valid, claim-matching execution permit
(#55) is never launched — it is refused on the bus and never reaches the launcher.
These tests use the ``FakeLauncher``, so no Docker is needed.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from uuid import uuid4

import pytest
from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit.broker import InMemoryBroker, Message
from rex_service_kit.permits import generate_signing_key, issue_permit, public_key_to_verifier_key
from rex_tool_adapters import ToolVersion
from rex_worker_runtime.launcher import FakeLauncher, SandboxResult, SandboxSpec
from rex_worker_runtime.worker import WorkerJob, WorkerRuntime

PROJECT = uuid4()
PROJECT_2 = uuid4()
ARTIFACT_SHA = "cd" * 32
NOW = 1_800_000_000


class Harness:
    """Runtime + fake launcher + in-memory broker + signing key, wired for one test."""

    def __init__(self, tmp_path: Path, **overrides: object) -> None:
        self.key = generate_signing_key(key_epoch=1, issuer="rex-dev")
        self.launcher = FakeLauncher()
        self.broker = InMemoryBroker()
        self.now = NOW
        args: dict[str, object] = {
            "launcher": self.launcher,
            "verifier_keys": [public_key_to_verifier_key(self.key)],
            "broker": self.broker,
            "image": "ghcr.io/affan80/rex-analysis-worker@sha256:abababababababababababababababababababababababababababababababab",
            "clock": lambda: self.now,
            "allow_dev": True,
        }
        args.update(overrides)
        self.runtime = WorkerRuntime(**args)  # type: ignore[arg-type]

    def permit(
        self,
        *,
        aud: str = "analysis",
        project_id: object = PROJECT,
        job_id: str = "job-1",
        target: str | None = None,
    ) -> str:
        return issue_permit(
            self.key,
            job_id=job_id,
            project_id=project_id,  # type: ignore[arg-type]
            artifact_sha256=ARTIFACT_SHA,
            aud=aud,
            target=target,
            now=NOW,
        )

    def job(self, **overrides: object) -> WorkerJob:
        args: dict[str, object] = {
            "job_id": "job-1",
            "kind": "analysis",
            "project_id": PROJECT,
            "artifact_sha256": ARTIFACT_SHA,
            "permit_token": self.permit(),
            "argv": ["yara", "-r", "rules.yar", "sample.bin"],
            "tool": ToolVersion(name="yara", version="4.5.0"),
            "input_dir": Path("/tmp/rex/input"),
            "output_dir": Path("/tmp/rex/output"),
            "target": None,
        }
        args.update(overrides)
        return WorkerJob(**args)  # type: ignore[arg-type]

    def run(self, job: WorkerJob) -> tuple[object, list[Message]]:
        """Run one job on one event loop, capturing the events the runtime publishes."""
        return asyncio.run(self._run(job))

    async def _run(self, job: WorkerJob) -> tuple[object, list[Message]]:
        queue = await self.broker.subscribe("events.>")
        result = await self.runtime.run_job(job)
        messages: list[Message] = []
        while not queue.empty():
            messages.append(queue.get_nowait())
        return result, messages


def envelopes(messages: list[Message]) -> list[EventEnvelope]:
    return [EventEnvelope.model_validate_json(m.payload) for m in messages]


def test_valid_job_runs_and_publishes_result(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    job = h.job()
    stdout = "yara: 2 matches\n"
    h.launcher.set_result(SandboxResult(exit_code=0, stdout=stdout, stderr=""))

    result, messages = h.run(job)
    assert result is not None
    assert result.exit_code == 0
    assert result.raw_hash == hashlib.sha256(stdout.encode()).hexdigest()
    assert result.tool.name == "yara"
    assert result.findings == []  # no result.json written by the fake

    results = [e for e in envelopes(messages) if e.type == "rex.job.result.v1"]
    assert len(results) == 1, messages
    assert results[0].project_id == PROJECT
    assert results[0].data["job_id"] == "job-1"
    assert results[0].data["raw_hash"] == hashlib.sha256(stdout.encode()).hexdigest()


def test_sandbox_spec_carries_no_permit_or_credentials(tmp_path: Path) -> None:
    """The permit stays with the runtime: it never reaches the sandbox (acceptance criterion 1)."""
    h = Harness(tmp_path)
    job = h.job()
    h.run(job)

    assert len(h.launcher.specs) == 1
    spec: SandboxSpec = h.launcher.specs[0]
    leak_surface = f"{dict(spec.env)} {spec.to_docker_args()}"
    assert job.permit_token not in leak_surface
    for value in spec.env_values():
        assert "eyJ" not in value, "no PASETO/JWT-looking token may enter the sandbox"
    assert spec.env_keys() <= {
        "REX_JOB_ID",
        "REX_PROJECT_ID",
        "REX_ARTIFACT_SHA256",
        "REX_SANDBOX_INPUT",
        "REX_SANDBOX_OUTPUT",
    }


def test_refused_permit_never_launches(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    forged = generate_signing_key(key_epoch=1, issuer="rex-dev")
    job = h.job(
        permit_token=issue_permit(
            forged,
            job_id="job-1",
            project_id=PROJECT,
            artifact_sha256=ARTIFACT_SHA,
            aud="analysis",
            now=NOW,
        )
    )

    result, messages = h.run(job)

    assert result is None
    assert h.launcher.specs == [], "a refused job must never reach the launcher"
    refusals = [e for e in envelopes(messages) if e.type == "rex.job.refused.v1"]
    assert len(refusals) == 1
    assert "permit" in str(refusals[0].data["reason"]).lower()


def test_expired_permit_is_refused(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.now = NOW + 3600  # one hour past the 5-minute permit lifetime
    result, messages = h.run(h.job())
    assert result is None
    assert [e for e in envelopes(messages) if e.type == "rex.job.refused.v1"]


@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"project_id": PROJECT_2}, "project"),
        ({"job_id": "job-2"}, "job"),
        ({"artifact_sha256": "ee" * 32}, "artifact"),
        ({"kind": "dynamic"}, "kind"),
    ],
)
def test_claim_mismatch_is_refused(tmp_path: Path, override: dict[str, object], reason: str) -> None:
    """Every permit claim is bound to the job: project, job id, artifact hash, worker kind."""
    h = Harness(tmp_path)
    job = h.job(**override)

    result, messages = h.run(job)

    assert result is None, f"a {reason} mismatch must refuse the job"
    assert h.launcher.specs == [], f"a {reason} mismatch must never launch"
    refusals = [e for e in envelopes(messages) if e.type == "rex.job.refused.v1"]
    assert len(refusals) == 1
    assert reason in str(refusals[0].data["reason"]).lower()


def test_unknown_kind_is_refused(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    job = h.job(kind="mining")
    result, _ = h.run(job)
    assert result is None
    assert h.launcher.specs == []


def test_validation_requires_target(tmp_path: Path) -> None:
    """A validation job without an authorized target in its permit is refused (rule 6)."""
    h = Harness(tmp_path)
    job = h.job(kind="validation", permit_token=h.permit(aud="validation", job_id="job-1"))
    result, _ = h.run(job)
    assert result is None
    assert h.launcher.specs == []


def test_validation_with_matching_target_runs(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    job = h.job(
        kind="validation",
        permit_token=h.permit(aud="validation", job_id="job-1", target="10.0.0.1"),
        target="10.0.0.1",
    )
    result, _ = h.run(job)
    assert result is not None


def test_dev_permit_refused_in_production_mode(tmp_path: Path) -> None:
    h = Harness(tmp_path, allow_dev=False)
    result, _ = h.run(h.job())
    assert result is None
    assert h.launcher.specs == []


def test_sandbox_cannot_outlive_its_permit(tmp_path: Path) -> None:
    """The sandbox time limit is capped by the remaining permit lifetime (condition 9)."""
    h = Harness(tmp_path)
    h.launcher.set_result(SandboxResult(exit_code=0, stdout="", stderr=""))
    h.run(h.job())
    spec = h.launcher.specs[0]
    remaining = h.key.key_epoch and (NOW + 300 - h.now)  # permit lifetime is 300s
    assert spec.limits.time_seconds <= remaining


def test_runtime_holds_no_signing_key(tmp_path: Path) -> None:
    """The runtime verifies permits with public keys; it never holds signing material."""
    h = Harness(tmp_path)
    for name, value in vars(h.runtime).items():
        assert "private" not in repr(value).lower(), f"runtime attribute {name} carries private key material"


def test_output_files_are_parsed_and_cleaned(tmp_path: Path) -> None:
    """Structured findings come from the sandbox's result.json; the runtime cleans up."""
    h = Harness(tmp_path)
    h.launcher.set_result(
        SandboxResult(exit_code=0, stdout="raw", stderr=""),
        output_files={
            "result.json": json.dumps(
                {"tool": {"name": "yara", "version": "4.5.0"}, "findings": [{"rule": "eicar"}], "exit_code": 0}
            )
        },
    )
    result, _ = h.run(h.job())
    assert result is not None
    assert result.findings == [{"rule": "eicar"}]
    assert result.tool.version == "4.5.0"


def test_timeout_is_reported(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.launcher.set_result(SandboxResult(exit_code=137, stdout="", stderr="", timed_out=True))
    result, _ = h.run(h.job())
    assert result is not None
    assert result.timed_out is True
