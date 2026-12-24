"""Regression tests for the sandbox output surface (issues #275, #257).

The launcher used to ``chmod 0o777`` every per-run output directory and bind-mount it
into the sandbox: any local user could tamper with another job's ``result.json`` before
``read_result_json`` consumed it (#275), and the writable bind could never be made
noexec/nosuid — docker's ``-v`` mode syntax rejects those flags (#257).

The fix gives the directory to the sandbox user by ownership (the mode is never
world-writable in any branch), and mounts the output through a per-run local volume
bound to the host directory with ``o=bind,noexec,nosuid`` — kernel-enforced flags plus
live host persistence through the bind. The docker calls are faked here; the real-Docker
round trip (including the noexec probe against the volume) lives in
``test_worker_sandbox.py`` and the pipeline tests.
"""

from __future__ import annotations

import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

from rex_worker_runtime.launcher import DockerLauncher, _volume_create_argv, prepare_output_dir
from rex_worker_runtime.sandbox import SANDBOX_GID, SANDBOX_UID, SandboxLimits, build_spec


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
    return subprocess.CompletedProcess(argv, returncode=0, stdout="", stderr="")


# --- ownership branches (issue #275) -------------------------------------------


def test_root_launcher_gives_the_dir_to_the_sandbox_user(tmp_path: Path) -> None:
    """The root branch (the production worker deployment): chown to the sandbox user,
    0o750. Root is simulated the way ``prepare_output_dir`` observes it — a ``chown``
    call that succeeds — because CI runners are not root (and REX_FAIL_ON_SKIP=1 forbids
    skips). The chmod is a real filesystem operation: the mode bits are asserted on the
    real directory."""
    output_dir = tmp_path / "owned"
    with (
        patch("rex_worker_runtime.launcher.os.chown", return_value=None) as fake_chown,
        patch("rex_worker_runtime.launcher.os.getuid", return_value=0),
        patch("rex_worker_runtime.launcher.os.getgid", return_value=0),
    ):
        assert prepare_output_dir(output_dir) is None  # the pinned sandbox user stays
    assert fake_chown.call_args_list[0][0] == (output_dir, SANDBOX_UID, SANDBOX_GID)
    bits = _mode_bits(output_dir)
    assert bits == 0o750  # owner-write only: neither group- nor world-writable
    assert bits & 0o022 == 0


def test_non_root_fallback_is_never_world_writable(tmp_path: Path) -> None:
    """Without any chown capability the mode is owner-only and the SANDBOX USER becomes
    the directory's owner — the hole stays closed, the run still works."""
    output_dir = tmp_path / "fallback"
    with (
        patch("rex_worker_runtime.launcher.os.chown", side_effect=PermissionError(1, "not permitted")),
        patch("rex_worker_runtime.launcher.os.getuid", return_value=1001),
        patch("rex_worker_runtime.launcher.os.getgid", return_value=1001),
    ):
        user = prepare_output_dir(output_dir)
    assert user == "1001:1001"
    bits = _mode_bits(output_dir)
    assert bits & 0o002 == 0  # world-writable is the vulnerability being fixed
    assert bits & 0o020 == 0  # not even group-writable without the group


def test_partial_chown_group_branch(tmp_path: Path) -> None:
    """A launcher that can change the group (member of gid 65532) gets 0o770."""

    output_dir = tmp_path / "group"

    def chown_only_group(path, uid, gid):
        if uid == -1:
            return None  # group change granted
        raise PermissionError(1, "not permitted")

    with patch("rex_worker_runtime.launcher.os.chown", side_effect=chown_only_group):
        assert prepare_output_dir(output_dir) is None  # the sandbox gid writes
    bits = _mode_bits(output_dir)
    assert bits == 0o770
    assert bits & 0o002 == 0  # still never world-writable


def test_prepare_creates_missing_parents(tmp_path: Path) -> None:
    output_dir = tmp_path / "a" / "b" / "c"
    with patch("rex_worker_runtime.launcher.os.chown", side_effect=PermissionError(1, "no")):
        prepare_output_dir(output_dir)
    assert output_dir.exists()


def test_the_launcher_substitutes_the_dir_owner_when_chown_fails(tmp_path: Path) -> None:
    """On a non-root host the spec's --user becomes the output dir's owner: the sandbox
    writes through the volume as the directory's owner, never as world."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)
    pinned_argv = spec.to_docker_args()
    assert "65532:65532" in pinned_argv  # the spec default
    with (
        patch("rex_worker_runtime.launcher.os.chown", side_effect=PermissionError(1, "not permitted")),
        patch("rex_worker_runtime.launcher.os.getuid", return_value=1001),
        patch("rex_worker_runtime.launcher.os.getgid", return_value=1001),
        patch("rex_worker_runtime.launcher.subprocess.run", side_effect=_ok_run) as calls,
    ):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0
    run_argv = [call[0][0] for call in calls.call_args_list if call[0][0][1] == "run"][0]
    assert "1001:1001" in run_argv, run_argv
    assert "65532:65532" not in run_argv
    assert _mode_bits(output_dir) & 0o002 == 0  # still never world-writable


# --- the per-run volume (issue #257) -------------------------------------------


def test_the_launcher_creates_and_removes_the_output_volume(tmp_path: Path) -> None:
    """The volume lifecycle wraps the run: create (bind,noexec,nosuid) -> run -> rm."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)
    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=_ok_run) as calls:
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0
    argvs = [call[0][0] for call in calls.call_args_list]
    kinds = [argv[1] for argv in argvs]
    assert kinds == ["volume", "run", "volume"], kinds
    create, run_argv, remove = argvs
    assert create[:2] == ["docker", "volume"] and create[2] == "create"
    assert create[create.index("--name") + 1] == spec.output_volume
    assert f"device={output_dir}" in create
    assert "o=bind,noexec,nosuid" in create, "the kernel flags are the whole point (issue #257)"
    mounts = [run_argv[i + 1] for i, v in enumerate(run_argv) if v == "-v"]
    assert f"{spec.output_volume}:/rex/output:rw" in mounts, run_argv
    assert remove[:3] == ["docker", "volume", "rm"]
    assert remove[remove.index("--force") + 1] == spec.output_volume
    # the host output dir is exposed ONLY through the volume's device= — never a direct bind
    assert str(output_dir) not in " ".join(run_argv), "the host dir must not be bind-mounted directly"


def test_the_volume_create_failure_refuses_the_run(tmp_path: Path) -> None:
    """No volume, no sandbox: the run is refused with the CLI error instead of falling
    back to a plain (unhardened) bind."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def volume_fails(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "volume":
            return subprocess.CompletedProcess(argv, returncode=1, stdout="", stderr="cannot create volume")
        return _ok_run(argv)

    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=volume_fails) as calls:
        result = DockerLauncher().run(spec)
    assert result.exit_code == 126
    assert "cannot create volume" in result.stderr
    argvs = [call[0][0] for call in calls.call_args_list]
    assert [argv[1] for argv in argvs] == ["volume", "volume"], "create fails, cleanup runs, the sandbox never starts"


def test_volume_create_argv_is_bound_to_the_output_dir(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    spec = _spec(tmp_path, output_dir)
    argv = _volume_create_argv(spec)
    assert argv[argv.index("--name") + 1] == spec.output_volume
    assert argv[argv.index("--opt") + 1] == "type=none"
    assert f"device={output_dir}" in argv
    assert "o=bind,noexec,nosuid" in argv


def test_a_volume_rm_failure_does_not_mask_the_run(tmp_path: Path) -> None:
    """The cleanup is best effort: a failed volume removal does not change the result."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def rm_fails(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "volume" and argv[2] == "rm":
            raise subprocess.TimeoutExpired(cmd=argv, timeout=30)
        return _ok_run(argv)

    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=rm_fails):
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0


def test_hostile_job_ids_make_safe_volume_names(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir, job_id="../../pwned $(rm -rf)")
    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=_ok_run) as calls:
        DockerLauncher().run(spec)
    create_argv = [call[0][0] for call in calls.call_args_list][0]
    name = create_argv[create_argv.index("--name") + 1]
    assert "/" not in name and "$" not in name and " " not in name, name
    assert name.startswith("rex-out-")


def test_the_timeout_still_removes_the_volume(tmp_path: Path) -> None:
    """A wall-clock kill does not leak the volume."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)

    def timeout_on_run(argv: list[str], _timeout: int = 0, **_kwargs: object) -> subprocess.CompletedProcess:
        if argv[1] == "run":
            raise subprocess.TimeoutExpired(cmd=argv, timeout=spec.limits.time_seconds, output=b"partial")
        return _ok_run(argv)

    with patch("rex_worker_runtime.launcher.subprocess.run", side_effect=timeout_on_run) as calls:
        result = DockerLauncher().run(spec)
    assert result.timed_out is True
    assert result.exit_code == 137
    kinds = [call[0][0][1] for call in calls.call_args_list]
    assert kinds == ["volume", "run", "volume"], kinds  # create, run (killed), rm
