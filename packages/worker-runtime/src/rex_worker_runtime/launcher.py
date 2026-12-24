"""Sandbox launchers (issue #54): the real Docker one, and a fake for tests.

The output story (issues #257/#275): the per-run output directory is pre-created owner-
only (:func:`prepare_output_dir` — the ``chmod 0o777`` that let any local user tamper
with another job's ``result.json`` is gone), transferred to the sandbox identity when
the launcher can, and mounted into the sandbox through a **per-run local volume bound
with ``o=bind,noexec,nosuid``** — the kernel mount flags docker's ``-v`` mode syntax
cannot carry (issue #257), while the writes persist on the host because the volume IS a
bind of the host directory (issue #275). The launcher creates the volume before the run
and removes it after; the container itself is ``--rm``'d as before.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from rex_worker_runtime.sandbox import OUTPUT_VOLUME_OPTIONS, SANDBOX_GID, SANDBOX_UID, SandboxSpec


@dataclass(frozen=True)
class SandboxResult:
    """What one sandbox run produced. ``stdout`` is the raw tool output; only its hash
    leaves the runtime (rule 1: tool output is data, and it is not stored raw)."""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def raw_hash(self) -> str:
        return hashlib.sha256(self.stdout.encode("utf-8")).hexdigest()


class SandboxLauncher(Protocol):
    """Runs one :class:`~rex_worker_runtime.sandbox.SandboxSpec` and returns the result."""

    def run(self, spec: SandboxSpec) -> SandboxResult:  # pragma: no cover - protocol
        ...


def prepare_output_dir(output_dir: Path) -> str | None:
    """Pre-create the per-run output directory owned by the sandbox user (issue #275).

    The old ``chmod 0o777`` let ANY local user write into (or tamper with) another
    job's ``result.json`` before ``read_result_json`` consumed it. The directory is
    instead made writable for exactly one identity, and the function returns the
    ``--user`` value the sandbox must run as:

    - root launcher (the production worker deployment): ``chown 65532:65532`` and
      ``chmod 0o750``; returns ``None`` — the spec keeps the pinned sandbox user;
    - non-root but able to change the group to 65532 (a provisioned operator):
      ``chgrp 65532`` and ``chmod 0o770``; returns ``None`` too (the sandbox's
      gid writes);
    - neither (a developer laptop, a CI runner): ``chmod 0o750`` (owner-only) and
      returns the CURRENT uid:gid — the sandbox then runs as the directory's owner.
      The mode is never loosened to make a mis-provisioned host work; the sandbox
      identity adapts instead.
    """
    if not output_dir.exists():
        output_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chown(output_dir, SANDBOX_UID, SANDBOX_GID)
        output_dir.chmod(0o750)
        return None
    except PermissionError:
        pass
    try:
        os.chown(output_dir, -1, SANDBOX_GID)  # keep the uid, change the group
        output_dir.chmod(0o770)
        return None
    except PermissionError:
        pass
    output_dir.chmod(0o750)  # owner-only; never world-writable
    return f"{os.getuid()}:{os.getgid()}"


def _volume_create_argv(spec: SandboxSpec) -> list[str]:
    """``docker volume create`` for the spec's per-run output volume (issues #257/#275).

    The local driver binds the host output directory into the volume with kernel mount
    flags (OUTPUT_VOLUME_OPTIONS: ``type=none``, ``o=bind,noexec,nosuid``). The directory
    must exist (prepare_output_dir makes it) and is never loosened.
    """
    assert "type=none" in OUTPUT_VOLUME_OPTIONS and "o=bind,noexec,nosuid" in OUTPUT_VOLUME_OPTIONS
    argv = ["docker", "volume", "create", "--driver", "local", "--name", spec.output_volume]
    for option in OUTPUT_VOLUME_OPTIONS:
        argv += ["--opt", option]
    argv += ["--opt", f"device={spec.output_dir}"]
    return argv


class DockerLauncher:
    """Launches the sandbox with the real Docker CLI.

    The argv comes from ``spec.to_docker_args()`` — the launcher adds nothing, so the
    hardening cannot be weakened here. The one adaptation is the container user: when
    the launcher cannot transfer the output directory to the pinned sandbox uid (issue
    #275), the sandbox runs as the directory's owner instead of the directory ever
    becoming world-writable. The wall-clock limit is enforced by
    ``subprocess.run(timeout=...)``: a timed-out run is killed and reported as
    ``timed_out``, not retried (MaxDeliver=1 semantics, #53).
    """

    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Create the output volume, launch the sandbox, remove the volume."""
        owner_user = prepare_output_dir(spec.output_dir)
        effective = replace(spec, user=owner_user) if owner_user else spec
        volume = subprocess.run(_volume_create_argv(effective), capture_output=True, text=True, timeout=30, check=False)
        try:
            if volume.returncode != 0:
                return SandboxResult(exit_code=126, stdout="", stderr=volume.stderr)
            argv = effective.to_docker_args()
            try:
                done = subprocess.run(
                    argv, capture_output=True, text=True, timeout=spec.limits.time_seconds, check=False
                )
                result = SandboxResult(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr)
            except subprocess.TimeoutExpired as exc:
                stdout = exc.stdout or ""
                if isinstance(stdout, bytes):  # defensive: the timeout path has used both
                    stdout = stdout.decode("utf-8", errors="replace")
                result = SandboxResult(
                    exit_code=137, stdout=stdout, stderr=str(exc.stderr or "timed out"), timed_out=True
                )
        finally:
            try:
                subprocess.run(
                    ["docker", "volume", "rm", "--force", spec.output_volume],
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
            except subprocess.TimeoutExpired, OSError:  # noqa: BLE001 - cleanup is best effort
                pass
        return result


class FakeLauncher:
    """A launcher for tests: records the specs it is given and replays a canned result."""

    def __init__(self) -> None:
        self.specs: list[SandboxSpec] = []
        self._result = SandboxResult(exit_code=0, stdout="", stderr="")
        self._output_files: dict[str, str] = {}

    def set_result(self, result: SandboxResult, *, output_files: dict[str, str] | None = None) -> None:
        self._result = result
        self._output_files = output_files or {}

    def run(self, spec: SandboxSpec) -> SandboxResult:
        self.specs.append(spec)
        output_dir = spec.output_dir
        output_dir.mkdir(parents=True, exist_ok=True)
        for name, content in self._output_files.items():
            (output_dir / name).write_text(content, encoding="utf-8")
        return self._result


def read_result_json(output_dir: Path) -> tuple[dict | None, list[dict]]:
    """Read the sandbox's structured ``result.json`` (``ToolResult`` data, rule 1).

    Returns ``(tool_info, findings)``; both empty when the file is absent or malformed —
    malformed tool output is data, never an error that escapes the runtime.
    """
    path = output_dir / "result.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError, json.JSONDecodeError:
        return None, []
    if not isinstance(payload, dict):
        return None, []
    tool = payload.get("tool") if isinstance(payload.get("tool"), dict) else None
    raw_findings = payload.get("findings")
    findings = raw_findings if isinstance(raw_findings, list) else []
    return tool, [f for f in findings if isinstance(f, dict)]


def cleanup_output_dir(output_dir: Path) -> None:
    """Remove the per-run output directory (best effort; the runtime owns it)."""
    shutil.rmtree(output_dir, ignore_errors=True)
