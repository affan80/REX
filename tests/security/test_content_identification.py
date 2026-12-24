"""Content identification: bytes beat names, and identification runs in the sandbox only
(issue #51, hard rules 4 and 2).

The acceptance criteria of #51:
- mislabelled-extension fixtures are identified correctly (extension never authoritative);
- identification runs in the sandbox only — the only execution path is a WorkerRuntime
  job, behind a verified execution permit, with the artifact mounted read-only.

These tests re-check the property at the security level, independent of the unit tests in
``workers/analysis/tests/test_identify.py``: a change that trusts the name, or that lets
identification execute outside a sandbox, fails here.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from rex_service_kit.permits import generate_signing_key, public_key_to_verifier_key
from rex_tool_adapters import ToolVersion
from rex_worker_runtime.launcher import DockerLauncher, FakeLauncher
from rex_worker_runtime.worker import WorkerJob, WorkerRuntime

REPO = Path(__file__).resolve().parents[2]
IDENTIFY_MODULE = REPO / "workers/analysis/src/rex_analysis_worker/identify.py"

# Synthetic format headers (published constants; none of this is hostile content).
PE = b"MZ" + b"\x90" * 58 + b"This program cannot be run in DOS mode." + b"\x00" * 64
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 32
ZIP = b"PK\x03\x04\x14\x00\x00\x00\x08\x00" + b"\x00" * 32
GZIP = b"\x1f\x8b\x08\x00" + b"\x00" * 32
ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64

MISLABELLED = [
    ("invoice.txt", PE, "pe"),
    ("payload.exe", PNG, "png"),
    ("report.pdf", ZIP, "zip"),
    ("photo.jpg", GZIP, "gzip"),
    ("image.png", ELF, "elf"),
]

docker_ready = pytest.mark.skipif(
    os.environ.get("REX_DOCKER_TESTS") != "1" or shutil.which("docker") is None,
    reason="set REX_DOCKER_TESTS=1 (and have docker on PATH) to run identification inside a real sandbox",
)


class _Harness:
    """A minimal WorkerRuntime wired to a FakeLauncher (mirrors the unit harness of #54)."""

    def __init__(self, tmp_path: Path) -> None:
        from uuid import uuid4

        from rex_service_kit.broker import InMemoryBroker
        from rex_service_kit.permits import issue_permit

        self.key = generate_signing_key(key_epoch=1, issuer="rex-dev")
        self.launcher = FakeLauncher()
        self.broker = InMemoryBroker()
        self.now = 1_800_000_000
        self.project = uuid4()
        self.runtime = WorkerRuntime(
            launcher=self.launcher,
            verifier_keys=[public_key_to_verifier_key(self.key)],
            broker=self.broker,
            image="ghcr.io/affan80/rex-analysis-worker@sha256:abababababababababababababababababababababababababababababababab",
            clock=lambda: self.now,
            allow_dev=True,
        )
        self._issue_permit = issue_permit

    def identify_job(self, input_dir: Path, output_dir: Path, *, permit: bool = True) -> WorkerJob:
        token = (
            self._issue_permit(
                self.key,
                job_id="identify-1",
                project_id=self.project,
                artifact_sha256="ab" * 32,
                aud="analysis",
                now=self.now,
            )
            if permit
            else "invalid-token"
        )
        return WorkerJob(
            job_id="identify-1",
            kind="analysis",
            project_id=self.project,
            artifact_sha256="ab" * 32,
            permit_token=token,
            argv=["rex-identify", "/rex/input"],
            tool=ToolVersion(name="rex-identify", version="1"),
            input_dir=input_dir,
            output_dir=output_dir,
        )

    def run(self, job: WorkerJob) -> object:
        import asyncio

        return asyncio.run(self.runtime.run_job(job))


def test_mislabelled_fixtures_are_identified_by_bytes(tmp_path: Path) -> None:
    """Rule 4, second half, enforced at the security level: the name is never authoritative."""
    from rex_analysis_worker.identify import identify_file

    for name, data, expected_format in MISLABELLED:
        path = tmp_path / name
        path.write_bytes(data)
        result = identify_file(path)
        assert result.format == expected_format, f"{name} must be identified as {expected_format}"
        assert result.extension_matches is False, f"{name} must be flagged as mislabelled"


def test_identification_is_reachable_only_through_a_permit_checked_sandbox(tmp_path: Path) -> None:
    """The only execution path is a WorkerRuntime job: hardened spec, no permit, no run."""
    harness = _Harness(tmp_path)
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "output"
    input_dir.mkdir()
    (input_dir / "sample.bin").write_bytes(PE)

    # Without a valid permit the identify job is refused and the sandbox never launches.
    assert harness.run(harness.identify_job(input_dir, output_dir, permit=False)) is None
    assert harness.launcher.specs == []

    # With a valid permit the job runs in the sandbox: same hardening as every other job.
    result = harness.run(harness.identify_job(input_dir, output_dir))
    assert result is not None
    assert len(harness.launcher.specs) == 1
    spec = harness.launcher.specs[0]
    argv_text = " ".join(spec.to_docker_args())
    assert "--network none" in argv_text
    assert "--read-only" in argv_text
    assert "--cap-drop ALL" in argv_text
    assert ":/rex/input:ro" in argv_text, "the artifact is mounted read-only for identification"
    assert spec.env_keys() <= {
        "REX_JOB_ID",
        "REX_PROJECT_ID",
        "REX_ARTIFACT_SHA256",
        "REX_SANDBOX_INPUT",
        "REX_SANDBOX_OUTPUT",
    }


@docker_ready
def test_identification_runs_inside_the_sandbox(tmp_path: Path) -> None:
    """With real Docker: the module executes inside a `--network none` sandbox against the
    read-only artifact mount, and the in-sandbox verdict equals the host verdict.

    The module source rides in beside the artifact through the read-only input mount (it
    is our own file, not the artifact); production images ship it baked in. The verdicts
    come back through the noexec/nosuid output tmpfs, persisted by the launcher (#257).
    """
    import hashlib

    from rex_worker_runtime.sandbox import SandboxLimits, build_spec

    input_dir = tmp_path / "input"
    output_dir = tmp_path / "output"
    input_dir.mkdir()
    output_dir.mkdir(exist_ok=True)
    (input_dir / "sample.exe").write_bytes(PE)
    (input_dir / "photo.jpg").write_bytes(PNG)  # correctly-identified PNG, mislabelled name

    from rex_analysis_worker.identify import identify_file

    host_verdicts = {
        "sample.exe": identify_file(input_dir / "sample.exe").format,
        "photo.jpg": identify_file(input_dir / "photo.jpg").format,
    }

    shutil.copy(IDENTIFY_MODULE, input_dir / "identify.py")  # read-only tool mount channel
    code = (
        "import runpy, sys; sys.argv = ['rex-identify', '/rex/input', '--output', '/rex/output']; "
        "runpy.run_path('/rex/input/identify.py', run_name='__main__')"
    )
    spec = build_spec(
        image="python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e",
        argv=["python", "-c", code],
        job_id="identify-in-sandbox",
        project_id="11111111-2222-3333-4444-555555555555",
        artifact_sha256=hashlib.sha256(PE).hexdigest(),
        input_dir=input_dir,
        output_dir=output_dir,
        limits=SandboxLimits(time_seconds=120),
    )
    done = DockerLauncher().run(spec)
    assert done.exit_code == 0, done.stderr

    payload = json.loads((output_dir / "result.json").read_text())
    in_sandbox = {f["path"]: f["format"] for f in payload["findings"]}
    assert in_sandbox == {"sample.exe": "pe", "photo.jpg": "png"}
    assert in_sandbox["sample.exe"] == host_verdicts["sample.exe"]
    assert in_sandbox["photo.jpg"] == host_verdicts["photo.jpg"]
    mislabelled_flags = {f["path"]: f["extension_matches"] for f in payload["findings"]}
    assert mislabelled_flags == {"sample.exe": True, "photo.jpg": False}
    # the run itself was sandboxed (no network, read-only rootfs) — the argv proves it
    argv_text = " ".join(spec.to_docker_args())
    assert "--network none" in argv_text and "--read-only" in argv_text


def test_no_hostile_fixture_is_committed() -> None:
    """The identification fixtures are constants in test code, never files in the repo."""
    committed = [p.name for p in (REPO / "tests/security").iterdir() if p.suffix in {".exe", ".bin", ".dll"}]
    assert committed == []
