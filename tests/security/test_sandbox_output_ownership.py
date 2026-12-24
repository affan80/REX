"""Regression tests for the sandbox output directory ownership (issue #275).

``DockerLauncher`` used to ``chmod 0o777`` every per-run output directory: any
local user could write into — or tamper with — another job's ``result.json``
before ``read_result_json`` consumed it, feeding forged findings/tool metadata
into the evidence chain. The fix gives the directory to the sandbox user by
ownership; the mode is never world-writable in any branch.
"""

from __future__ import annotations

import stat
from pathlib import Path
from unittest.mock import patch

import pytest
from rex_worker_runtime.launcher import DockerLauncher, prepare_output_dir
from rex_worker_runtime.sandbox import SANDBOX_GID, SANDBOX_UID, SandboxLimits, build_spec


def _spec(tmp_path: Path, output_dir: Path):
    input_dir = tmp_path / "input"
    input_dir.mkdir(exist_ok=True)
    return build_spec(
        image="python:3.15.2-slim",
        argv=["true"],
        job_id="job-275",
        project_id="11111111-2222-3333-4444-555555555555",
        artifact_sha256="ab" * 32,
        input_dir=input_dir,
        output_dir=output_dir,
        limits=SandboxLimits(time_seconds=5),
    )


def _mode_bits(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# --- the launcher prepares the directory --------------------------------------


def test_docker_launcher_prepares_the_output_dir(tmp_path: Path) -> None:
    output_dir = tmp_path / "fresh" / "nested"
    spec = _spec(tmp_path, output_dir)
    with patch("rex_worker_runtime.launcher.subprocess.run") as run:
        run.return_value.returncode = 0
        run.return_value.stdout = ""
        run.return_value.stderr = ""
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0
    # The directory exists and is NOT world-writable, whatever branch ran.
    assert output_dir.exists()
    assert _mode_bits(output_dir) & 0o002 == 0


def test_launcher_runs_the_sandbox_as_the_dir_owner_when_not_root(tmp_path: Path) -> None:
    """Non-root launcher: the spec's --user becomes the output dir's owner."""
    output_dir = tmp_path / "output"
    spec = _spec(tmp_path, output_dir)
    pinned_argv = spec.to_docker_args()
    assert "65532:65532" in pinned_argv  # the spec default

    with (
        patch("rex_worker_runtime.launcher.os.chown", side_effect=PermissionError(1, "not permitted")),
        patch("rex_worker_runtime.launcher.os.getuid", return_value=1001),
        patch("rex_worker_runtime.launcher.os.getgid", return_value=1001),
        patch("rex_worker_runtime.launcher.subprocess.run") as run,
    ):
        run.return_value.returncode = 0
        run.return_value.stdout = ""
        run.return_value.stderr = ""
        result = DockerLauncher().run(spec)
    assert result.exit_code == 0
    argv = run.call_args[0][0]
    assert "1001:1001" in argv, argv
    assert "65532:65532" not in argv
    assert _mode_bits(output_dir) & 0o002 == 0  # still never world-writable


def test_launcher_keeps_the_pinned_user_when_ownership_transfers(tmp_path: Path) -> None:
    """The chown path (root, or a provisioned group member) keeps 65532:65532."""
    output_dir = tmp_path / "owned"
    spec = _spec(tmp_path, output_dir)
    with (
        patch("rex_worker_runtime.launcher.os.chown", return_value=None),  # simulated root
        patch("rex_worker_runtime.launcher.os.getuid", return_value=0),
        patch("rex_worker_runtime.launcher.os.getgid", return_value=0),
        patch("rex_worker_runtime.launcher.subprocess.run") as run,
    ):
        run.return_value.returncode = 0
        run.return_value.stdout = ""
        run.return_value.stderr = ""
        DockerLauncher().run(spec)
    argv = run.call_args[0][0]
    assert "65532:65532" in argv


def test_docker_launcher_preps_an_existing_directory_too(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    output_dir.chmod(0o777)  # as if it had been created loose before
    spec = _spec(tmp_path, output_dir)
    with patch("rex_worker_runtime.launcher.subprocess.run") as run:
        run.return_value.returncode = 0
        run.return_value.stdout = ""
        run.return_value.stderr = ""
        DockerLauncher().run(spec)
    assert _mode_bits(output_dir) & 0o002 == 0


# --- ownership branches --------------------------------------------------------


def test_root_launcher_gives_the_dir_to_the_sandbox_user(tmp_path: Path) -> None:
    """The root branch (the production worker deployment): chown to the sandbox user, 0o750.

    Root is simulated the way ``prepare_output_dir`` observes it — a ``chown`` call that
    succeeds — because CI runners are not root (and REX_FAIL_ON_SKIP=1 forbids skips). The
    chmod is a real filesystem operation: the mode bits are asserted on the real directory.
    """
    output_dir = tmp_path / "owned"
    with (
        patch("rex_worker_runtime.launcher.os.chown", return_value=None) as fake_chown,
        patch("rex_worker_runtime.launcher.os.getuid", return_value=0),
        patch("rex_worker_runtime.launcher.os.getgid", return_value=0),
    ):
        assert prepare_output_dir(output_dir) is None  # the pinned sandbox user stays
    assert fake_chown.call_args_list[0][0] == (output_dir, SANDBOX_UID, SANDBOX_GID)
    bits = _mode_bits(output_dir)
    assert bits == 0o750  # owner-write only: neither group- nor world-writable in the root branch
    assert bits & 0o022 == 0


def test_non_root_fallback_is_never_world_writable(tmp_path: Path) -> None:
    """Without any chown capability the mode is owner-only and the SANDBOX USER
    becomes the directory's owner — the hole stays closed, the run still works."""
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
    prepare_output_dir(output_dir)
    assert output_dir.is_dir()
