"""Regression tests for the sandbox output surface (issues #275, #257).

The launcher used to ``chmod 0o777`` every per-run output directory and bind-mount it
into the sandbox: any local user could tamper with another job's ``result.json`` before
``read_result_json`` consumed it (#275), and the writable bind could never be made
noexec/nosuid — docker's ``-v`` mode syntax rejects those flags (#257).

The fix makes the host output directory owner-only (0o700) and the ONLY writer is the
runtime itself: the sandbox writes its output into an in-container tmpfs, and
``DockerLauncher`` persists it with ``docker cp`` after the container exits, then removes
the container. The subprocess calls are faked here; the real-Docker round trip lives in
``test_worker_sandbox.py`` and the pipeline tests.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

from rex_worker_runtime.launcher import DockerLauncher, prepare_output_dir
from rex_worker_runtime.sandbox import SANDBOX_OUTPUT_MOUNT, SandboxLimits, build_spec


def _spec(tmp_path: Path, output_dir: Path, job_id: str = "job-275"):
    input_dir = tmp_path / "input"
    input_dir.mkdir(exist_ok=True)
    return build_spec(
        image="python:3.15.2-slim",
        argv=["true"],
        job_id=job_id,
        project_id="11111111-2222-3333-4444-555555555555",
        artifact_sha256="ab" * 32,
        input_dir=input_dir,
        output_dir=output_dir,
        limits=SandboxLimits(time_seconds=5),
    )


def _mode_bits(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _ok_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(argv, returncode=0, stdout="", stderr="")


# --- the host-side directory ---------------------------------------------------


def test_prepare_output_dir_is_owner_only(tmp_path: Path) -> None:
    """Issue #275: the per-run directory is writable by exactly the runtime identity."""
    output_dir = tmp_path / "fresh" / "nested"
    prepare_output_dir(output_dir)
    assert output_dir.exists()
    bits = _mode_bits(output_dir)
    assert bits & 0o022 == 0, "the output dir must never be group/world-writable"
    assert bits & 0o077 == 0, "owner-only (0o700) — no other identity touches result.json"


def test_prepare_output_dir_tightens_a_loose_directory(tmp_path: Path) -> None:
    output_dir = tmp_path / "loose"
    output_dir.mkdir()
    output_dir.chmod(0o777)  # as if a previous run had left it loose
    prepare_output_dir(output_dir)
    assert _mode_bits(output_dir) == 0o700


def test_the_launcher_prepares_the_directory_before_running(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)
    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=_ok_run):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0
    assert output_dir.exists()
    assert _mode_bits(output_dir) & 0o077 == 0


# --- the container lifecycle: run -> cp -> rm ----------------------------------


def _argvs(run: object) -> list[list[str]]:
    return [call[0][0] for call in run.call_args_list]  # type: ignore[attr-defined]


def test_run_persists_the_output_then_removes_the_container(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)
    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=_ok_run) as run:
        DockerLauncher().run(spec)
    argvs = _argvs(run)
    assert len(argvs) == 3, argvs
    run_argv, cp_argv, rm_argv = argvs
    # 1. the hardened run: named, never --rm (the container must survive to be copied out)
    assert run_argv[0:2] == ["docker", "run"]
    assert "--rm" not in run_argv
    assert run_argv[run_argv.index("--name") + 1] == spec.container_name
    assert f"{spec.output_dir}:{SANDBOX_OUTPUT_MOUNT}" not in " ".join(run_argv), (
        "the host output dir must never be bind-mounted into the sandbox (issue #275)"
    )
    # 2. the output is copied out of the container's tmpfs
    assert cp_argv[:3] == ["docker", "cp", f"{spec.container_name}:{SANDBOX_OUTPUT_MOUNT}/."], cp_argv
    assert cp_argv[3] == str(output_dir)
    # 3. the container is removed
    assert rm_argv[:4] == ["docker", "rm", "--force", spec.container_name], rm_argv


def test_run_copies_even_when_the_tool_fails(tmp_path: Path) -> None:
    """A non-zero sandbox exit still persists its output: a failed run's evidence matters."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def failed(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess:
        code = 1 if argv[1] == "run" else 0
        return subprocess.CompletedProcess(argv, returncode=code, stdout="", stderr="boom")

    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=failed) as run:
        result = DockerLauncher().run(spec)
    assert result.exit_code == 1
    assert "boom" in result.stderr
    assert len(_argvs(run)) == 3, "cp and rm still ran after a failed run"


def test_a_failed_copy_is_reported_not_swallowed(tmp_path: Path) -> None:
    """If the output cannot be persisted, the result says so instead of silently
    returning an empty output directory (the runtime would report a result-less run)."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def cp_fails(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "cp":
            return subprocess.CompletedProcess(argv, returncode=1, stdout="", stderr="No such container")
        return _ok_run(argv)

    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=cp_fails):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0  # the tool itself succeeded
    assert "failed to persist the sandbox output" in result.stderr
    assert "No such container" in result.stderr


def test_a_timeout_still_persists_and_cleans_up(tmp_path: Path) -> None:
    """A wall-clock kill does not leak the container, and whatever the sandbox wrote
    before the kill is still persisted (the old bind semantics kept partial output)."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def timeout_on_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "run":
            raise subprocess.TimeoutExpired(cmd=argv, timeout=spec.limits.time_seconds, output=b"partial")
        return _ok_run(argv)

    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=timeout_on_run) as run:
        result = DockerLauncher().run(spec)
    assert result.timed_out is True
    assert result.exit_code == 137
    assert result.stdout == "partial"
    argvs = _argvs(run)
    assert any(argv[1] == "cp" for argv in argvs), "partial output is persisted too"
    assert any(argv[1] == "rm" for argv in argvs), "no container is left behind"


def test_hostile_job_ids_make_safe_container_names(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir, job_id="../../pwned $(rm -rf)")
    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=_ok_run) as run:
        DockerLauncher().run(spec)
    run_argv = _argvs(run)[0]
    name = run_argv[run_argv.index("--name") + 1]
    assert "/" not in name and "$" not in name and " " not in name, name
    assert name.startswith("rex-sbx-")


def test_the_spec_keeps_the_pinned_sandbox_user(tmp_path: Path) -> None:
    """Issue #275, resolved differently: the sandbox user never needs host-side identity
    — the launcher's directory is owner-only and the sandbox never writes it. The argv
    therefore keeps the pinned non-root user, and no chown of the host directory happens."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)
    argv = spec.to_docker_args()
    assert argv[argv.index("--user") + 1] == "65532:65532"
    with patch("os.chown", side_effect=AssertionError("no chown")) as chown:
        prepare_output_dir(output_dir)
    assert chown.call_count == 0
    assert os.stat(output_dir).st_uid == os.getuid(), "the runtime user owns the directory"
