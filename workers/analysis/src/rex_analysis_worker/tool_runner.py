"""The sandbox tool runner: one entrypoint that executes a tool and writes the contract.

The worker runtime launches the job argv directly inside the sandbox (issue #54). Tools
like yara or syft print raw text/JSON; the runtime's evidence path needs the structured
``result.json`` contract (tool, findings, exit_code, timed_out — rule 1: output is data).
``rex-tool`` is the bridge: it runs the real binary as a subprocess (argv list, never a
shell string — rule 1), parses its output with a per-tool parser, and writes the contract
to ``/rex/output``.

Per-tool parsers are pure functions over the tool's stdout, so they are unit-tested here
with canned output, and the real binaries are exercised end-to-end (issue #77).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

OUTPUT_DIR = Path("/rex/output")
TOOL_TIMEOUT_SECONDS = 120


def parse_yara(stdout: str) -> list[dict]:
    """YARA prints one match per line: ``<rule> <path>``. Malformed lines are data, dropped."""
    findings = []
    for line in stdout.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].startswith("/"):
            findings.append({"kind": "yara_match", "rule": parts[0], "path": parts[1]})
    return findings


def parse_syft(stdout: str) -> list[dict]:
    """Syft --output json: an artifact list. Malformed JSON is data, dropped (rule 1)."""
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return []
    artifacts = payload.get("artifacts") if isinstance(payload, dict) else None
    if not isinstance(artifacts, list):
        return []
    findings = []
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        name = artifact.get("name")
        if not isinstance(name, str):
            continue
        findings.append(
            {
                "kind": "syft_package",
                "name": name,
                "version": artifact.get("version"),
                "type": artifact.get("type"),
                "found_by": artifact.get("foundBy"),
            }
        )
    return findings


PARSERS = {"yara": parse_yara, "syft": parse_syft}

# Tool versions are the pinned image versions (workers/analysis/Dockerfile pins them; the
# version here is what the evidence record carries — rule: the tool version is recorded).
TOOL_VERSIONS = {"yara": "4.5.2", "syft": "1.57.2"}


def run_tool(argv: list[str], output_dir: Path, *, timeout_seconds: int = TOOL_TIMEOUT_SECONDS) -> int:
    """Run ``rex-tool <tool> [args...]``: execute the binary, parse, write the contract."""
    if len(argv) < 1:
        print("usage: rex-tool <tool> [args...]", file=sys.stderr)
        return 2
    tool = argv[0]
    parser = PARSERS.get(tool)
    if parser is None:
        print(f"rex-tool: unknown tool {tool!r}", file=sys.stderr)
        return 2
    timed_out = False
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_seconds, check=False)
        stdout, exit_code = done.stdout, done.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        exit_code = 137
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": {"name": tool, "version": TOOL_VERSIONS.get(tool, "unknown")},
        "findings": parser(stdout),
        "exit_code": exit_code,
        "timed_out": timed_out,
    }
    (output_dir / "result.json").write_text(json.dumps(payload), encoding="utf-8")
    print(stdout, end="")
    return exit_code


def main(argv: list[str] | None = None) -> int:
    """Entry point: ``rex-tool <tool> [args...]``."""
    args = list(sys.argv[1:] if argv is None else argv)
    return run_tool(args, OUTPUT_DIR)


if __name__ == "__main__":
    raise SystemExit(main())
