"""REX analysis worker (issue #54, ADR-016).

This module runs INSIDE the sandbox as the image's entrypoint. It holds no
credentials and has no network: the hardened ``docker run`` argv built by
``rex-worker-runtime`` guarantees that (no capabilities, read-only rootfs, non-root
user, noexec tmpfs). Its whole world is two mounts:

- ``/rex/input`` (read-only): the staged artifact,
- ``/rex/output`` (writable): where the structured ``result.json`` goes.

The job arrives as JSON on stdin — command arguments are data, never a shell string
(rule 1), and nothing here is parsed from the tool's output. Raw tool output goes to
stdout, which the runtime hashes for the evidence core (#57); the structured findings
come later from the tool adapter parsing, not from the sample.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

INPUT_DIR = Path("/rex/input")
OUTPUT_DIR = Path("/rex/output")
TIMEOUT_EXIT = 137  # what a SIGKILL'd process reports; matches the launcher's timeout result


def _fail(message: str) -> int:
    print(f"rex-analysis-worker: {message}", file=sys.stderr)
    return 2


def run(argv: list[str], *, time_seconds: int, cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run the tool command. argv is a list (never a shell string, rule 1)."""
    return subprocess.run(argv, capture_output=True, text=True, timeout=time_seconds, cwd=cwd, check=False)


def main() -> int:
    try:
        job = json.loads(sys.stdin.read())
    except json.JSONDecodeError as exc:
        return _fail(f"the job on stdin is not JSON: {exc}")

    if not isinstance(job, dict):
        return _fail("the job must be a JSON object")
    argv = job.get("argv")
    tool = job.get("tool")
    limits = job.get("limits", {})
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
        return _fail("the job's 'argv' must be a non-empty list of strings")
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
        return _fail("the job's 'tool' must be an object with a 'name'")
    time_seconds = limits.get("time_seconds") if isinstance(limits, dict) else None
    if not isinstance(time_seconds, int) or time_seconds <= 0:
        return _fail("the job's 'limits.time_seconds' must be a positive integer")

    try:
        done = run(argv, time_seconds=min(time_seconds, 300), cwd=INPUT_DIR if INPUT_DIR.is_dir() else Path("/"))
    except subprocess.TimeoutExpired:
        sys.stdout.write("the tool ran past its time limit and was killed\n")
        result = {"tool": tool, "findings": [], "exit_code": TIMEOUT_EXIT, "timed_out": True}
        _write_result(result)
        return TIMEOUT_EXIT
    except FileNotFoundError:
        return _fail(f"the tool binary is not in the image: {argv[0]!r}")

    # Raw tool output goes to the container's stdout/stderr; the runtime hashes it (rule 1).
    sys.stdout.write(done.stdout)
    sys.stderr.write(done.stderr)
    result = {"tool": tool, "findings": [], "exit_code": done.returncode, "timed_out": False}
    _write_result(result)
    return done.returncode


def _write_result(result: dict[str, object]) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "result.json").write_text(json.dumps(result), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
