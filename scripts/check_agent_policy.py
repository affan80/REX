#!/usr/bin/env python3
"""Agent policy checker for REX (issue #35).

Validates .claude/settings.json, .claude/hooks/guard_samples.py and .mcp.json
against REX's rules for AI coding agents in a malware-adjacent public repo.

  AGENT-SETTINGS   .claude/settings.json exists and is a JSON object
  AGENT-HOOK       a PreToolUse hook on Bash runs an existing script, and that script
                   blocks a sample path and unparseable input (it fails closed)
  AGENT-DENY       Read denies cover sample, quarantine and env files
  AGENT-NETWORK    curl and wget are denied and not allowed; WebFetch is limited to domains
  AGENT-ALLOW      no allow rule grants a whole tool
  AGENT-SANDBOX    sandbox on, failIfUnavailable, no unsandboxed commands
  AGENT-BYPASS     bypass-permissions mode is disabled and not the default
  MCP-FILE         .mcp.json exists and has an mcpServers object
  MCP-SECRET       no credential is written into .mcp.json (use ${VAR})
  MCP-FORBIDDEN    no server is given storage, provider, worker or sample access
  MCP-PIN          npx/uvx packages are pinned to an exact version
  MCP-TRANSPORT    remote servers use https

Findings never echo a secret value. Output: '<path>: <CODE> <detail>' per finding;
exit 1 if any, else 0.
Run: python3 scripts/check_agent_policy.py [--root DIR]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

SETTINGS = ".claude/settings.json"
MCP = ".mcp.json"
REQUIRED_READ_DENIES = [
    "Read(**/.rex-samples/**)", "Read(**/quarantine/**)", "Read(**/samples/**)",
    "Read(**/.env)", "Read(**/.env.local)", "Read(**/.env.*.local)",
]
REQUIRED_BASH_DENIES = ["Bash(curl *)", "Bash(wget *)"]
WHOLE_TOOL = {"Bash", "Bash(*)", "Bash(**)", "Read", "Read(*)", "Read(**)", "Edit", "Edit(*)", "Write", "Write(*)", "*"}
SECRET_VALUE = re.compile(r"(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,})")
SECRET_NAME = re.compile(r"token|key|secret|password|passwd|auth|credential", re.IGNORECASE)
SECRET_FLAG = re.compile(r"^--?[\w-]*(token|key|secret|password)[\w-]*[= ](?P<value>.+)$", re.IGNORECASE)
VAR_REF = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}")
FORBIDDEN_VAR = re.compile(r"\$\{[^}]*(S3|MINIO|BUCKET|STORAGE|PROVIDER|ANTHROPIC|OPENAI|GEMINI|WORKER|SIGNING|PRIVATE_KEY)[^}]*\}", re.IGNORECASE)
FORBIDDEN_PATH = re.compile(r"\.rex-samples|quarantine|(^|[/\\])samples([/\\]|$)", re.IGNORECASE)
EXACT_PIN = re.compile(r"^(@[^/@]+/)?[^@/]+@\d+\.\d+\.\d+([-+][\w.]+)?$")
PACKAGE_RUNNERS = {"npx", "bunx", "uvx", "pnpx"}


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, path: str, code: str, detail: str) -> None:
        self.lines.append(f"{path}: {code} {detail}")


def load_json(root: Path, rel: str) -> object | None:
    try:
        return json.loads((root / rel).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def run_hook(script: Path, stdin: str) -> int | None:
    try:
        return subprocess.run([sys.executable, str(script)], input=stdin, capture_output=True, text=True, timeout=20, check=False).returncode
    except (OSError, subprocess.SubprocessError):
        return None


def check_hook(root: Path, settings: dict, report: Report) -> None:
    groups = (settings.get("hooks") or {}).get("PreToolUse") if isinstance(settings.get("hooks"), dict) else None
    scripts: list[Path] = []
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        names = re.split(r"[|,\s]+", str(group.get("matcher", "")))
        if "Bash" not in names and "*" not in names:
            continue
        for handler in group.get("hooks") or []:
            command = handler.get("command", "") if isinstance(handler, dict) else ""
            command = re.sub(r"\$\{?CLAUDE_PROJECT_DIR\}?", str(root), command)
            match = re.search(r"([^\s\"']+\.py)", command)
            if match:
                scripts.append(Path(match.group(1)))
    if not scripts:
        report(SETTINGS, "AGENT-HOOK", "no PreToolUse hook on Bash that runs a Python script")
        return
    for script in scripts:
        if not script.is_file():
            report(SETTINGS, "AGENT-HOOK", f"hook script {script.name} does not exist")
            continue
        sample = json.dumps({"tool_name": "Bash", "tool_input": {"command": "./quarantine/sample.bin"}})
        if run_hook(script, sample) != 2:
            report(SETTINGS, "AGENT-HOOK", f"{script.name} does not block a command that runs a quarantine file")
        if run_hook(script, "not json") != 2:
            report(SETTINGS, "AGENT-HOOK", f"{script.name} fails open on input it cannot parse")


def check_settings(root: Path, report: Report) -> None:
    settings = load_json(root, SETTINGS)
    if not isinstance(settings, dict):
        report(SETTINGS, "AGENT-SETTINGS", "missing, unreadable or not a JSON object")
        return
    perms = settings.get("permissions") if isinstance(settings.get("permissions"), dict) else {}
    allow = [r for r in perms.get("allow", []) if isinstance(r, str)] if isinstance(perms.get("allow"), list) else []
    deny = [r for r in perms.get("deny", []) if isinstance(r, str)] if isinstance(perms.get("deny"), list) else []
    check_hook(root, settings, report)
    for rule in REQUIRED_READ_DENIES:
        if rule not in deny:
            report(SETTINGS, "AGENT-DENY", f"missing deny rule {rule}")
    for rule in REQUIRED_BASH_DENIES:
        if rule not in deny:
            report(SETTINGS, "AGENT-NETWORK", f"missing deny rule {rule}")
    for rule in allow:
        if re.match(r"^Bash\((curl|wget)\b", rule) or rule in {"WebFetch", "WebFetch(*)"}:
            report(SETTINGS, "AGENT-NETWORK", f"allow rule {rule} opens arbitrary hosts; use WebFetch(domain:...)")
        elif rule in WHOLE_TOOL:
            report(SETTINGS, "AGENT-ALLOW", f"allow rule {rule} grants a whole tool")
    box = settings.get("sandbox") if isinstance(settings.get("sandbox"), dict) else {}
    if box.get("enabled") is not True:
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.enabled must be true")
    if box.get("failIfUnavailable") is not True:
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.failIfUnavailable must be true")
    if box.get("allowUnsandboxedCommands") is not False:
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.allowUnsandboxedCommands must be false")
    if perms.get("disableBypassPermissionsMode") != "disable":
        report(SETTINGS, "AGENT-BYPASS", 'permissions.disableBypassPermissionsMode must be "disable"')
    if perms.get("defaultMode") == "bypassPermissions":
        report(SETTINGS, "AGENT-BYPASS", "permissions.defaultMode must not be bypassPermissions")


def check_server(name: str, server: object, report: Report) -> None:
    if not isinstance(server, dict):
        report(MCP, "MCP-FILE", f"server {name} is not an object")
        return
    for field in ("env", "headers"):
        values = server.get(field)
        for key, value in (values.items() if isinstance(values, dict) else []):
            if isinstance(value, str) and SECRET_NAME.search(str(key)) and not VAR_REF.search(value):
                report(MCP, "MCP-SECRET", f"server {name}: {field}.{key} holds a literal value; use ${{VAR}}")
    args = [a for a in server.get("args", []) if isinstance(a, str)] if isinstance(server.get("args"), list) else []
    for arg in args:
        flag = SECRET_FLAG.match(arg)
        if flag and not VAR_REF.search(flag.group("value")):
            report(MCP, "MCP-SECRET", f"server {name}: a credential flag has a literal value; use ${{VAR}}")
    for text in strings(server):
        if SECRET_VALUE.search(text):
            report(MCP, "MCP-SECRET", f"server {name}: a value looks like a credential")
        if FORBIDDEN_VAR.search(text):
            report(MCP, "MCP-FORBIDDEN", f"server {name}: references storage, provider, worker or signing credentials")
        if FORBIDDEN_PATH.search(re.sub(r"\$\{[^}]*\}", "", text)):
            report(MCP, "MCP-FORBIDDEN", f"server {name}: references a sample or quarantine path")
    url = server.get("url")
    if isinstance(url, str) and not url.startswith(("https://", "${")):
        report(MCP, "MCP-TRANSPORT", f"server {name}: remote url must use https")
    command = str(server.get("command", ""))
    if command.rsplit("/", 1)[-1] in PACKAGE_RUNNERS:
        package = next((a for a in args if not a.startswith("-")), "")
        if not EXACT_PIN.match(package):
            report(MCP, "MCP-PIN", f"server {name}: pin the package to an exact version (name@x.y.z)")


def check_mcp(root: Path, report: Report) -> None:
    data = load_json(root, MCP)
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        report(MCP, "MCP-FILE", "missing, unreadable or no mcpServers object")
        return
    for name, server in servers.items():
        check_server(str(name), server, report)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX agent policy checker")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    root = parser.parse_args(argv).root.resolve()
    report = Report()
    check_settings(root, report)
    check_mcp(root, report)
    if report.lines:
        print("\n".join(report.lines))
        return 1
    print("agent policy OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
