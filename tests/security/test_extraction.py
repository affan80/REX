"""Safe archive extraction: rule 5 enforced inside the sandbox (issue #52).

The threat model reserves ``tests/security/test_extraction.py`` for rule 5. The
extractor (``rex_analysis_worker.extraction``, running in the analysis worker image)
enforces the ADR-0017 defaults — the merged ``ToolLimits`` values — and rejects the
three fixture families the acceptance criteria name: zip bombs, path traversal and
symlinks. Nothing a rejected entry points at is ever written; extraction output stays
on the sandbox tmpfs.

The unit-level tests live in ``workers/analysis/tests/test_extraction.py``; this file
re-checks the security property with the shared hostile fixtures and, where Docker
exists, inside a real sandbox.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from tests.security.hostile_fixtures import make_path_traversal_zip, make_symlink_escape_zip, make_zip_bomb

REPO = Path(__file__).resolve().parents[2]
EXTRACT_MODULE = REPO / "workers/analysis/src/rex_analysis_worker/extraction.py"

docker_ready = pytest.mark.skipif(
    os.environ.get("REX_DOCKER_TESTS") != "1" or shutil.which("docker") is None,
    reason="set REX_DOCKER_TESTS=1 (and have docker on PATH) to run extraction inside a real sandbox",
)


@pytest.fixture(scope="module")
def extractor() -> object:
    from rex_analysis_worker.extraction import ExtractionLimits

    return ExtractionLimits()


def test_zip_bomb_fixture_is_rejected(tmp_path: Path, extractor: object) -> None:
    """The shared hostile fixture (100x ratio) dies at the ratio cap; nothing expands."""
    from rex_analysis_worker.extraction import extract_archive

    bomb = make_zip_bomb(tmp_path / "bomb.zip", ratio=100, target_uncompressed=10 * 1024 * 1024)
    root = tmp_path / "work"
    report = extract_archive(bomb, root, extractor)  # type: ignore[arg-type]
    rejected = [v for v in report.verdicts if v.verdict.startswith("rejected")]
    assert rejected and report.truncated
    on_disk = sum(p.stat().st_size for p in root.rglob("*") if p.is_file())
    assert on_disk < 1024 * 1024, "a rejected bomb must not land on disk"


def test_traversal_fixture_writes_nothing_outside_the_root(tmp_path: Path, extractor: object) -> None:
    from rex_analysis_worker.extraction import extract_archive

    evil = make_path_traversal_zip(tmp_path / "evil.zip")
    root = tmp_path / "work"
    report = extract_archive(evil, root, extractor)  # type: ignore[arg-type]
    assert all("traversal" in v.verdict for v in report.verdicts if v.verdict.startswith("rejected"))
    escaped = [p for p in tmp_path.rglob("*") if p.is_file() and root not in p.parents and p != evil]
    assert escaped == []


def test_symlink_fixture_is_never_materialised(tmp_path: Path, extractor: object) -> None:
    from rex_analysis_worker.extraction import extract_archive

    root = tmp_path / "work"
    report = extract_archive(make_symlink_escape_zip(tmp_path / "link.zip"), root, extractor)  # type: ignore[arg-type]
    assert any("symlink" in v.verdict for v in report.verdicts if v.verdict.startswith("rejected"))
    assert [p for p in root.rglob("*") if p.is_symlink()] == []


def test_extraction_only_runs_as_a_sandbox_job(tmp_path: Path) -> None:
    """The only execution path is a WorkerRuntime job: permit required, hardened spec."""
    import asyncio
    from uuid import uuid4

    from rex_service_kit.broker import InMemoryBroker
    from rex_service_kit.permits import generate_signing_key, issue_permit, public_key_to_verifier_key
    from rex_tool_adapters import ToolVersion
    from rex_worker_runtime.launcher import FakeLauncher, SandboxResult
    from rex_worker_runtime.worker import WorkerJob, WorkerRuntime

    key = generate_signing_key(key_epoch=1, issuer="rex-dev")
    launcher = FakeLauncher()
    project = uuid4()
    now = 1_800_000_000
    runtime = WorkerRuntime(
        launcher=launcher,
        verifier_keys=[public_key_to_verifier_key(key)],
        broker=InMemoryBroker(),
        image="ghcr.io/affan80/rex-analysis-worker@sha256:abababababababababababababababababababababababababababababababab",
        clock=lambda: now,
        allow_dev=True,
    )

    def job(*, permit: bool) -> WorkerJob:
        return WorkerJob(
            job_id="extract-1",
            kind="analysis",
            project_id=project,
            artifact_sha256="ab" * 32,
            permit_token=issue_permit(
                key,
                job_id="extract-1",
                project_id=project,
                artifact_sha256="ab" * 32,
                aud="analysis",
                now=now,
            )
            if permit
            else "invalid",
            argv=["rex-extract", "/rex/input"],
            tool=ToolVersion(name="rex-extract", version="1"),
            input_dir=tmp_path / "input",
            output_dir=tmp_path / "output",
        )

    input_dir = tmp_path / "input"
    input_dir.mkdir()
    make_zip_bomb(input_dir / "bomb.zip", ratio=100, target_uncompressed=10 * 1024 * 1024)

    # No permit, no extraction: the sandbox is never launched.
    assert asyncio.run(runtime.run_job(job(permit=False))) is None
    assert launcher.specs == []

    # With a permit the job runs in the sandbox; the extraction root is the sandbox tmpfs.
    launcher.set_result(SandboxResult(exit_code=0, stdout="extracted 0 file(s)", stderr=""))
    result = asyncio.run(runtime.run_job(job(permit=True)))
    assert result is not None
    spec = launcher.specs[0]
    argv_text = " ".join(spec.to_docker_args())
    assert "--network none" in argv_text and "--read-only" in argv_text
    assert ":/rex/input:ro" in argv_text
    assert "rex-extract" in argv_text


@docker_ready
def test_extraction_runs_inside_the_sandbox(tmp_path: Path) -> None:
    """With real Docker: the extractor runs in a `--network none` sandbox; the traversal
    entries are rejected in-sandbox and nothing escapes the tmpfs root."""
    import hashlib

    from rex_worker_runtime.launcher import DockerLauncher
    from rex_worker_runtime.sandbox import SandboxLimits, build_spec

    input_dir = tmp_path / "input"
    output_dir = tmp_path / "output"
    input_dir.mkdir()
    output_dir.mkdir(exist_ok=True)
    make_path_traversal_zip(input_dir / "evil.zip")
    (input_dir / "safe.zip").parent.mkdir(exist_ok=True)

    shutil.copy(EXTRACT_MODULE, output_dir / "extraction.py")  # the per-run output volume is writable
    spec = build_spec(
        image="python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e",
        argv=[
            "python",
            "-c",
            (
                "import runpy, sys; sys.argv = ['rex-extract', '/rex/input', '--output', '/rex/output', "
                "'--root', '/tmp/rex-extract']; runpy.run_path('/rex/output/extraction.py', run_name='__main__')"
            ),
        ],
        job_id="extract-in-sandbox",
        project_id="11111111-2222-3333-4444-555555555555",
        artifact_sha256=hashlib.sha256(b"fixtures").hexdigest(),
        input_dir=input_dir,
        output_dir=output_dir,
        limits=SandboxLimits(time_seconds=120, tmpfs_mb=256),
    )
    done = DockerLauncher().run(spec)
    assert done.exit_code == 0, done.stderr
    payload = json.loads((output_dir / "result.json").read_text())
    verdicts = {f["path"]: f["verdict"] for f in payload["findings"]}
    assert verdicts["evil.zip!../../../etc/passwd"].startswith("rejected")
    assert verdicts["evil.zip!../../../etc/passwd"] == "rejected:traversal"
