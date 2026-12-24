"""Regression tests for executor image admission (issue #276).

The runtime used to launch ``self.image`` with no verifier-side check: the
permit verifies the job, never the executor, so a mutable tag or a registry
compromise silently changed what executes. Admission pins the executor by
digest (and optionally by cosign signature) before the sandbox is specified.
"""

from __future__ import annotations

from uuid import UUID

import pytest
from rex_worker_runtime.admission import CosignBinaryVerifier, ImageAdmission, ImageRefused
from rex_worker_runtime.launcher import FakeLauncher
from rex_worker_runtime.worker import WorkerJob, WorkerRuntime

PROJECT = UUID("00000000-0000-4000-8000-00000000000a")
DIGEST = "sha256:" + "ab" * 32
OTHER_DIGEST = "sha256:" + "cd" * 32
PINNED = f"ghcr.io/affan80/rex-analysis-worker@{DIGEST}"
UNPINNED = "ghcr.io/affan80/rex-analysis-worker:dev"


# --- reference shape -----------------------------------------------------------


def test_pinned_image_is_admitted() -> None:
    assert ImageAdmission().admit(PINNED) == DIGEST


def test_tagged_then_pinned_image_is_admitted() -> None:
    assert ImageAdmission().admit(f"ghcr.io/affan80/rex-analysis-worker:v1.0.0@{DIGEST}") == DIGEST


def test_mutable_tag_is_refused() -> None:
    with pytest.raises(ImageRefused, match="not digest-pinned"):
        ImageAdmission().admit(UNPINNED)


def test_unpinned_reference_is_refused() -> None:
    with pytest.raises(ImageRefused, match="not digest-pinned"):
        ImageAdmission().admit("ghcr.io/affan80/rex-analysis-worker")


def test_uppercase_digest_is_refused() -> None:
    with pytest.raises(ImageRefused, match="not digest-pinned"):
        ImageAdmission().admit("repo@sha256:" + "AB" * 32)


def test_short_digest_is_refused() -> None:
    with pytest.raises(ImageRefused, match="not digest-pinned"):
        ImageAdmission().admit("repo@sha256:" + "ab" * 31)


# --- operator allow-list --------------------------------------------------------


def test_allow_list_accepts_the_pinned_build() -> None:
    admission = ImageAdmission(allowed_digests=(DIGEST,))
    assert admission.admit(PINNED) == DIGEST


def test_allow_list_refuses_any_other_build() -> None:
    admission = ImageAdmission(allowed_digests=(DIGEST,))
    other = f"ghcr.io/affan80/rex-analysis-worker@{OTHER_DIGEST}"
    with pytest.raises(ImageRefused, match="allow-list"):
        admission.admit(other)


# --- cosign seam -----------------------------------------------------------------


class RecordingCosign:
    def __init__(self, ok: bool) -> None:
        self.ok = ok
        self.seen: list[str] = []

    def verify(self, image: str) -> None:
        self.seen.append(image)
        if not self.ok:
            raise ImageRefused("signature mismatch")


def test_cosign_verifier_runs_before_admission_succeeds() -> None:
    cosign = RecordingCosign(ok=True)
    admission = ImageAdmission(cosign=cosign)
    assert admission.admit(PINNED) == DIGEST
    assert cosign.seen == [PINNED]


def test_failed_signature_refuses_admission() -> None:
    admission = ImageAdmission(cosign=RecordingCosign(ok=False))
    with pytest.raises(ImageRefused, match="signature"):
        admission.admit(PINNED)


def test_cosign_binary_verifier_is_fail_closed(tmp_path) -> None:
    """A missing cosign binary refuses the launch (never allows it through)."""
    verifier = CosignBinaryVerifier(binary=str(tmp_path / "definitely-not-cosign"))
    with pytest.raises(ImageRefused, match="not available"):
        verifier.verify(PINNED)


def test_cosign_binary_verifier_reports_failure(tmp_path) -> None:
    script = tmp_path / "cosign"
    script.write_text("#!/bin/sh\necho 'no signature' >&2\nexit 1\n")
    script.chmod(0o755)
    verifier = CosignBinaryVerifier(binary=str(script))
    with pytest.raises(ImageRefused, match="verification failed"):
        verifier.verify(PINNED)


# --- the runtime refuses unadmitted executors ------------------------------------


def _job() -> WorkerJob:
    from rex_tool_adapters import ToolVersion

    return WorkerJob(
        job_id="job-276",
        kind="analysis",
        project_id=PROJECT,
        artifact_sha256="ab" * 32,
        permit_token="",  # replaced by the caller
        argv=["true"],
        tool=ToolVersion(name="true", version="1"),
        input_dir=None,  # type: ignore[arg-type]
        output_dir=None,  # type: ignore[arg-type]
    )


def _runtime(image: str, launcher: FakeLauncher, key, **overrides) -> WorkerRuntime:
    from rex_service_kit.broker import InMemoryBroker
    from rex_service_kit.permits import issue_permit, public_key_to_verifier_key

    verifier_key = public_key_to_verifier_key(key)
    permit = issue_permit(
        key,
        job_id="job-276",
        project_id=PROJECT,
        artifact_sha256="ab" * 32,
        aud="analysis",
        lifetime_seconds=300,
    )
    runtime = WorkerRuntime(
        launcher=launcher,
        verifier_keys=[verifier_key],
        broker=InMemoryBroker(),
        image=image,
        clock=lambda: 1_800_000_000,
        allow_dev=True,
        **overrides,
    )
    return runtime, permit


def test_runtime_refuses_an_unpinned_executor_image(key=None) -> None:
    """The headline: a mutable-tag executor never launches (issue #276)."""
    import asyncio

    from rex_service_kit.permits import generate_signing_key

    key = generate_signing_key(key_epoch=1)
    launcher = FakeLauncher()
    runtime, permit = _runtime(UNPINNED, launcher, key)
    job = _job()
    import dataclasses

    job = dataclasses.replace(job, permit_token=permit)
    result = asyncio.run(runtime.run_job(job))
    assert result is None  # refused, never launched
    assert launcher.specs == []


def test_runtime_launches_a_pinned_executor_image(tmp_path) -> None:
    import asyncio

    from rex_service_kit.broker import InMemoryBroker
    from rex_service_kit.permits import generate_signing_key, issue_permit, public_key_to_verifier_key

    key = generate_signing_key(key_epoch=1)
    launcher = FakeLauncher()
    verifier_key = public_key_to_verifier_key(key)
    permit = issue_permit(
        key,
        job_id="job-276",
        project_id=PROJECT,
        artifact_sha256="ab" * 32,
        aud="analysis",
        lifetime_seconds=300,
        now=1_800_000_000,
    )
    runtime = WorkerRuntime(
        launcher=launcher,
        verifier_keys=[verifier_key],
        broker=InMemoryBroker(),
        image=PINNED,
        clock=lambda: 1_800_000_000,
        allow_dev=True,
    )
    from rex_tool_adapters import ToolVersion

    job = WorkerJob(
        job_id="job-276",
        kind="analysis",
        project_id=PROJECT,
        artifact_sha256="ab" * 32,
        permit_token=permit,
        argv=["true"],
        tool=ToolVersion(name="true", version="1"),
        input_dir=tmp_path / "input",
        output_dir=tmp_path / "output",
    )
    result = asyncio.run(runtime.run_job(job))
    assert result is not None
    assert len(launcher.specs) == 1
