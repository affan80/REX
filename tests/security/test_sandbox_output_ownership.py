"""Regression tests for the sandbox output surface (issues #275, #257).

The launcher used to ``chmod 0o777`` every per-run output directory and bind-mount it
into the sandbox: any local user could tamper with another job's ``result.json`` before
``read_result_json`` consumed it (#275), and the writable bind could never be made
noexec/nosuid — docker's ``-v`` mode syntax rejects those flags (#257).

The fix makes the host output directory owner-only (0o700) and the ONLY writer is the
runtime itself: the sandbox writes its output into an in-container tmpfs, the container
runs DETACHED under the persistence wrapper, and ``DockerLauncher`` copies the output
out of the RUNNING container (``docker cp`` — a tmpfs dies with the container's mount
namespace, so the copy must happen while it is up), releases the wrapper with a stop
marker, reads the exit code and streams, and removes the container. The subprocess
calls are faked here; the real-Docker round trip lives in ``test_worker_sandbox.py``
and the pipeline tests.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import rex_worker_runtime.launcher as launcher_module
from rex_worker_runtime.launcher import DockerLauncher, prepare_output_dir
from rex_worker_runtime.sandbox import (
    SANDBOX_OUTPUT_MOUNT,
    SANDBOX_READY_MARKER,
    SandboxLimits,
    build_spec,
)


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


def _ok_run(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
    """A docker call that succeeds; the ready-marker copy succeeds; ``docker wait``
    reports the wrapper's exit 0."""
    stdout = "0" if "wait" in argv else ""
    return subprocess.CompletedProcess(argv, returncode=0, stdout=stdout, stderr="")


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
    with patch("rex_worker_runtime.launcher._run", side_effect=_ok_run):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0
    assert output_dir.exists()
    assert _mode_bits(output_dir) & 0o077 == 0


# --- the container lifecycle: run detached -> poll marker -> cp out -> wait -> logs -> rm ---


def _argvs(mock: object) -> list[list[str]]:
    """The docker argv of every recorded `_run` call, in order."""
    return [call[0][0] for call in mock.call_args_list]  # type: ignore[attr-defined]


def test_run_persists_the_output_from_the_running_container(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)
    with (
        patch("rex_worker_runtime.launcher._run", side_effect=_ok_run) as calls,
        patch.object(launcher_module, "POLL_INTERVAL_SECONDS", 0),
    ):
        DockerLauncher().run(spec)
    argvs = _argvs(calls)
    kinds = [argv[1] for argv in argvs]
    assert kinds == ["run", "cp", "cp", "wait", "logs", "rm"], kinds
    # 1. the hardened detached run: named, never --rm (the output is copied while running)
    run_argv = argvs[0]
    assert run_argv[0:2] == ["docker", "run"] and "--detach" in run_argv
    assert "--rm" not in run_argv
    assert run_argv[run_argv.index("--name") + 1] == spec.container_name
    assert f"{spec.output_dir}:{SANDBOX_OUTPUT_MOUNT}" not in " ".join(run_argv), (
        "the host output dir must never be bind-mounted into the sandbox (issue #275)"
    )
    # 2. the ready marker is polled out of the RUNNING container, then the output copy
    assert argvs[1][2] == f"{spec.container_name}:{SANDBOX_OUTPUT_MOUNT}/{SANDBOX_READY_MARKER}", argvs[1]
    assert argvs[2][:3] == ["docker", "cp", f"{spec.container_name}:{SANDBOX_OUTPUT_MOUNT}/."], argvs[2]
    assert argvs[2][3] == str(output_dir)
    # 3. the wrapper exits with the tool's code after the grace window; the streams follow
    assert argvs[3][1:3] == ["wait", spec.container_name]
    assert argvs[4][1:3] == ["logs", spec.container_name]
    # 4. the container is removed last, by name
    assert argvs[5][:4] == ["docker", "rm", "--force", spec.container_name], argvs[5]


def test_run_copies_even_when_the_tool_fails(tmp_path: Path) -> None:
    """A non-zero sandbox exit still persists its output: a failed run's evidence matters."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def failed(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        stdout = "1" if "wait" in argv else ""
        stderr = "boom" if "logs" in argv else ""
        return subprocess.CompletedProcess(argv, returncode=0, stdout=stdout, stderr=stderr)

    with (
        patch("rex_worker_runtime.launcher._run", side_effect=failed) as calls,
        patch.object(launcher_module, "POLL_INTERVAL_SECONDS", 0),
    ):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 1
    assert "boom" in result.stderr
    assert [argv[1] for argv in _argvs(calls)] == ["run", "cp", "cp", "wait", "logs", "rm"], (
        "the output is still persisted after a failed run"
    )


def test_a_failed_copy_is_reported_not_swallowed(tmp_path: Path) -> None:
    """If the output cannot be persisted, the result says so instead of silently
    returning an empty output directory (the runtime would report a result-less run)."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def cp_fails(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "cp" and argv[2].endswith("/."):
            return subprocess.CompletedProcess(argv, returncode=1, stdout="", stderr="No such container")
        return _ok_run(argv)

    with (
        patch("rex_worker_runtime.launcher._run", side_effect=cp_fails),
        patch.object(launcher_module, "POLL_INTERVAL_SECONDS", 0),
    ):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0  # the tool itself succeeded
    assert "failed to persist the sandbox output" in result.stderr
    assert "No such container" in result.stderr


def test_a_timeout_still_cleans_up_and_reports(tmp_path: Path) -> None:
    """A wall-clock kill does not leak the container and reports ``timed_out`` with the
    container's own state and logs as evidence."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def marker_never_appears(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "cp" and argv[2].endswith(SANDBOX_READY_MARKER):
            return subprocess.CompletedProcess(argv, returncode=1, stdout="", stderr="no such file")
        stdout = "running exit=0" if "inspect" in argv else ""
        return subprocess.CompletedProcess(argv, returncode=0, stdout=stdout, stderr="")

    with (
        patch("rex_worker_runtime.launcher._run", side_effect=marker_never_appears) as calls,
        patch.object(launcher_module, "POLL_INTERVAL_SECONDS", 0),
    ):
        result = DockerLauncher().run(spec)
    assert result.timed_out is True
    assert result.exit_code == 137
    assert "wall-clock budget" in result.stderr
    assert "running exit=0" in result.stderr
    kinds = [argv[1] for argv in _argvs(calls)]
    assert kinds[0] == "run" and kinds[-1] == "rm", kinds  # no copy out, no container left
    assert "cp" not in kinds[1:-1] or all(
        argv[2].endswith(SANDBOX_READY_MARKER) for argv in _argvs(calls)[1:-1] if argv[1] == "cp"
    )
    assert _argvs(calls)[-1][:4] == ["docker", "rm", "--force", spec.container_name]


def test_a_failed_start_never_touches_the_container_lifecycle(tmp_path: Path) -> None:
    """`docker run -d` failing (bad image) returns the CLI error; no cp, no rm."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def failed_start(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, returncode=125, stdout="", stderr="manifest unknown")

    with patch("rex_worker_runtime.launcher._run", side_effect=failed_start) as calls:
        result = DockerLauncher().run(spec)
    assert result.exit_code == 125
    assert "manifest unknown" in result.stderr
    assert _argvs(calls) == [spec.to_docker_args()]


def test_hostile_job_ids_make_safe_container_names(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir, job_id="../../pwned $(rm -rf)")
    with patch("rex_worker_runtime.launcher._run", side_effect=_ok_run) as calls:
        DockerLauncher().run(spec)
    run_argv = _argvs(calls)[0]
    name = run_argv[run_argv.index("--name") + 1]
    assert "/" not in name and "$" not in name and " " not in name, name
    assert name.startswith("rex-sbx-")


def test_the_ready_marker_never_reaches_the_host_output(tmp_path: Path) -> None:
    """The wrapper's metadata stays out of the tool output the runtime consumes."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def cp_writes_marker(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "cp" and argv[2].endswith("/."):
            (output_dir / SANDBOX_READY_MARKER).write_text("", encoding="utf-8")
            (output_dir / "result.json").write_text("{}", encoding="utf-8")
        return _ok_run(argv)

    with (
        patch("rex_worker_runtime.launcher._run", side_effect=cp_writes_marker),
        patch.object(launcher_module, "POLL_INTERVAL_SECONDS", 0),
    ):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0
    assert (output_dir / "result.json").exists()
    assert not (output_dir / SANDBOX_READY_MARKER).exists(), "the marker is deleted after the copy"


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
