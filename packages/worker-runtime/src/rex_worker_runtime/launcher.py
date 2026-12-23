"""Sandbox launchers (issue #54): the real Docker one, and a fake for tests."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from rex_worker_runtime.sandbox import SandboxSpec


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


class DockerLauncher:
    """Launches the sandbox with the real Docker CLI.

    The argv comes from ``spec.to_docker_args()`` — the launcher adds nothing, so the
    hardening cannot be weakened here. The wall-clock limit is enforced by
    ``subprocess.run(timeout=...)``: a timed-out run is killed and reported as
    ``timed_out``, not retried (MaxDeliver=1 semantics, #53).
    """

    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Launch the sandbox. The argv comes from ``spec.to_docker_args()`` — the launcher adds
        nothing, so the hardening cannot be weakened here."""
        output_dir = spec.output_dir
        if not output_dir.exists():
            output_dir.mkdir(parents=True, exist_ok=True)
        # The sandbox writes as uid 65532; a fresh per-run directory must accept that.
        output_dir.chmod(0o777)
        argv = spec.to_docker_args()
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=spec.limits.time_seconds, check=False)
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            if isinstance(stdout, bytes):  # defensive: the timeout path has used both
                stdout = stdout.decode("utf-8", errors="replace")
            return SandboxResult(exit_code=137, stdout=stdout, stderr=str(exc.stderr or "timed out"), timed_out=True)
        return SandboxResult(exit_code=done.returncode, stdout=done.stdout, stderr=done.stderr)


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
