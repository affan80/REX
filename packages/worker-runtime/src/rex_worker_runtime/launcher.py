"""Sandbox launchers (issue #54): the real Docker one, and a fake for tests.

The output story (issues #257/#275): the sandbox writes its output into an in-container
tmpfs (``noexec``/``nosuid``, size-capped — see :mod:`rex_worker_runtime.sandbox`). A
tmpfs dies with the container's mount namespace, so the launcher runs the container
DETACHED under the persistence wrapper shell (run the tool, drop a ready marker into the
live tmpfs, hold the container open for a grace window), polls the marker with
``docker cp`` — the same pathway that persists the output — copies the output OUT of the
running container, then reads the tool's exit code and streams via ``docker wait`` /
``docker logs`` and removes the container.

The sandbox never touches the host filesystem: the host output directory is owner-only
(0o700) and the only identity that writes it is the runtime that runs ``docker cp``.
That closes #275's cross-job ``result.json`` tampering (there is no bind mount to tamper
through) and #257's exec surface (docker's ``-v`` syntax cannot express
``noexec``/``nosuid``; a tmpfs can).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from rex_worker_runtime.sandbox import SANDBOX_GRACE_SECONDS, SANDBOX_OUTPUT_MOUNT, SANDBOX_READY_MARKER, SandboxSpec

POLL_INTERVAL_SECONDS = 0.25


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


def prepare_output_dir(output_dir: Path) -> None:
    """Pre-create the per-run output directory, owner-only (issue #275).

    The old ``chmod 0o777`` let ANY local user write into — or tamper with — another
    job's ``result.json`` before ``read_result_json`` consumed it. Now the directory is
    writable by exactly the runtime identity that launches the sandbox (the same identity
    ``docker cp`` runs as): ``0o700``, never loosened.
    """
    if not output_dir.exists():
        output_dir.mkdir(parents=True, exist_ok=True)
    output_dir.chmod(0o700)


def _run(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


class DockerLauncher:
    """Launches the sandbox with the real Docker CLI.

    The argv comes from ``spec.to_docker_args()`` — the launcher adds nothing, so the
    hardening cannot be weakened here. The container runs detached under the persistence
    wrapper (see :mod:`rex_worker_runtime.sandbox`); the wall-clock limit is enforced on
    the wait for the ready marker: a timed-out run is killed, reported as ``timed_out``
    WITH the container's own state and logs as evidence, never retried (MaxDeliver=1
    semantics, #53), and its container is always removed.
    """

    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Launch the sandbox, persist its output, release the container, clean up."""
        prepare_output_dir(spec.output_dir)
        started = _run(spec.to_docker_args(), spec.limits.time_seconds)
        if started.returncode != 0:
            # The container never started (bad image, bad reference): nothing to persist.
            return SandboxResult(exit_code=started.returncode, stdout="", stderr=started.stderr)
        try:
            note = self._await_ready(spec)
            if note is None:
                result = self._collect(spec)
            else:
                result = self._timed_out(spec, note)
        except subprocess.TimeoutExpired:
            result = self._timed_out(spec, "the docker CLI did not return in time")
        finally:
            _run(["docker", "rm", "--force", spec.container_name], 30)
        return result

    def _await_ready(self, spec: SandboxSpec) -> str | None:
        """Poll the ready marker out of the RUNNING container with ``docker cp`` — the
        persistence pathway itself. Returns ``None`` once the marker is out (the tool has
        finished and the tmpfs is live for the copy), or the reason the wall-clock budget
        ran out."""
        deadline = time.monotonic() + spec.limits.time_seconds
        fd, marker_host = tempfile.mkstemp(prefix="rex-ready-")
        os.close(fd)
        try:
            while time.monotonic() < deadline:
                done = _run(
                    [
                        "docker",
                        "cp",
                        f"{spec.container_name}:{SANDBOX_OUTPUT_MOUNT}/{SANDBOX_READY_MARKER}",
                        marker_host,
                    ],
                    15,
                )
                if done.returncode == 0:
                    return None
                time.sleep(POLL_INTERVAL_SECONDS)
        finally:
            Path(marker_host).unlink(missing_ok=True)
        return f"the sandbox did not finish within its {spec.limits.time_seconds}s wall-clock budget"

    def _collect(self, spec: SandboxSpec) -> SandboxResult:
        """Copy the output out of the RUNNING container, read the exit code and streams."""
        persisted = _run(["docker", "cp", f"{spec.container_name}:{SANDBOX_OUTPUT_MOUNT}/.", str(spec.output_dir)], 120)
        note = None
        if persisted.returncode != 0:
            note = f"rex: failed to persist the sandbox output: {persisted.stderr.strip()}"
        # The ready marker is runtime metadata, never tool output.
        (spec.output_dir / SANDBOX_READY_MARKER).unlink(missing_ok=True)
        # The wrapper exits with the tool's exit code once the grace window is over.
        waited = _run(["docker", "wait", spec.container_name], SANDBOX_GRACE_SECONDS + 30)
        try:
            exit_code = int((waited.stdout or "").strip())
        except ValueError:
            exit_code = 137  # the wait itself failed: the container was killed, not exited
        logs = _run(["docker", "logs", spec.container_name], 30)
        stderr = logs.stderr
        if note:
            stderr = f"{stderr}\n{note}".strip()
        return SandboxResult(exit_code=exit_code, stdout=logs.stdout, stderr=stderr)

    def _timed_out(self, spec: SandboxSpec, note: str) -> SandboxResult:
        """The ready marker never appeared within the wall-clock cap. The container's
        own logs and state name why (a tool that hangs, a wrapper error, a crash) —
        they are evidence, not decoration: a run that silently times out cannot be
        told apart from one the tool broke."""
        state = _run(
            [
                "docker",
                "inspect",
                "--format",
                "{{.State.Status}} exit={{.State.ExitCode}} err={{.State.Error}}",
                spec.container_name,
            ],
            30,
        )
        logs = _run(["docker", "logs", spec.container_name], 30)
        detail = " ".join(part for part in (state.stdout.strip(), state.stderr.strip()) if part)
        stderr = f"timed out ({note}"
        if detail:
            stderr = f"{stderr}; {detail}"
        stderr = f"{stderr})"
        if logs.stdout or logs.stderr:
            stderr = f"{stderr}\n--- container logs ---\n{logs.stdout}{logs.stderr}".rstrip()
        return SandboxResult(exit_code=137, stdout="", stderr=stderr, timed_out=True)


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
