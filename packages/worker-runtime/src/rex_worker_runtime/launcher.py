"""Sandbox launchers (issue #54): the real Docker one, and a fake for tests.

The output story (issues #257/#275): the sandbox writes its output into an in-container
tmpfs (``noexec``/``nosuid``, size-capped — see :mod:`rex_worker_runtime.sandbox`), and
``DockerLauncher`` persists that tmpfs to the host output directory with ``docker cp``
after the container exits. The sandbox never touches the host filesystem: the host
directory is owner-only (0o700) and the only identity that writes it is the runtime that
launches the container. That closes #275's cross-job ``result.json`` tampering (there is
no bind mount to tamper through) and #257's exec surface (docker's ``-v`` syntax cannot
express ``noexec``/``nosuid``; a tmpfs can).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from rex_worker_runtime.sandbox import SANDBOX_OUTPUT_MOUNT, SandboxSpec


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


class DockerLauncher:
    """Launches the sandbox with the real Docker CLI.

    The argv comes from ``spec.to_docker_args()`` — the launcher adds nothing, so the
    hardening cannot be weakened here. The container runs named (no ``--rm``); after it
    exits, the launcher copies the output tmpfs out and removes the container, in that
    order, so a crash never leaves the run's evidence stranded. The wall-clock limit is
    enforced by ``subprocess.run(timeout=...)``: a timed-out run is killed, whatever was
    written before the kill is still persisted, and the container is cleaned up.
    """

    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Launch the sandbox, persist its output, remove the container."""
        prepare_output_dir(spec.output_dir)
        try:
            done = subprocess.run(
                spec.to_docker_args(),
                capture_output=True,
                text=True,
                timeout=spec.limits.time_seconds,
                check=False,
            )
            result = SandboxResult(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr)
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            if isinstance(stdout, bytes):  # defensive: the timeout path has used both
                stdout = stdout.decode("utf-8", errors="replace")
            result = SandboxResult(exit_code=137, stdout=stdout, stderr=str(exc.stderr or "timed out"), timed_out=True)
        failure = _persist_output(spec)
        if failure:
            result = replace(result, stderr=f"{result.stderr}\n{failure}".strip())
        subprocess.run(
            ["docker", "rm", "--force", spec.container_name], capture_output=True, text=True, timeout=30, check=False
        )
        return result


def _persist_output(spec: SandboxSpec) -> str | None:
    """Copy the output tmpfs out of the (exited or killed) container. Returns a note for
    the result's stderr when the output could not be persisted, ``None`` otherwise."""
    done = subprocess.run(
        ["docker", "cp", f"{spec.container_name}:{SANDBOX_OUTPUT_MOUNT}/.", str(spec.output_dir)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if done.returncode == 0:
        return None
    return f"rex: failed to persist the sandbox output: {done.stderr.strip()}"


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
