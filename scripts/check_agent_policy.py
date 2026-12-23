#!/usr/bin/env python3
"""Agent policy checker for REX (issue #35).

Validates .claude/settings.json, .claude/hooks/guard_samples.py and .mcp.json
against REX's rules for AI coding agents in a malware-adjacent public repo.

  AGENT-SETTINGS   .claude/settings.json exists and is a JSON object
  AGENT-HOOK       a PreToolUse hook matching Bash runs an existing script, unfiltered and with
                   onFailure "block"; hooks are not disabled; the script blocks sample paths
                   and unparseable input and lets ordinary commands through
  AGENT-DENY       Read denies cover sample, quarantine and env files
  AGENT-NETWORK    curl and wget are denied and not allowed; WebFetch is limited to domains
  AGENT-ALLOW      no allow rule grants a whole tool or a shell or interpreter
  AGENT-SANDBOX    sandbox on, failIfUnavailable, no unsandboxed or excluded commands, no
                   allowRead into sample directories
  AGENT-BYPASS     bypass-permissions mode is disabled and not the default
  AGENT-MCP        project MCP servers are not auto-approved
  AGENT-PLUGIN     only approved plugins are enabled, from their official marketplace source,
                   without background auto-update (issue #36)
  MCP-FILE         .mcp.json exists and has an mcpServers object
  MCP-SECRET       no credential is written into .mcp.json (use ${VAR})
  MCP-FORBIDDEN    no server is given storage, provider, worker or sample access
  MCP-PIN          npx/uvx/pnpm dlx/npm exec packages are pinned to an exact version
  MCP-TRANSPORT    remote servers use https
  MCP-POSTGRES     the dev database server is the reviewed in-repo script run --read-only with
                   the read-only role's ${VAR} credentials, never the app's write password

Findings never echo a secret value. The hook script is executed with harmless probe inputs, so do
not point --root at a checkout you do not trust. Output: '<path>: <CODE> <detail>' per finding;
exit 1 if any, else 0.
Run: python3 scripts/check_agent_policy.py [--root DIR]
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

SETTINGS = ".claude/settings.json"
MCP = ".mcp.json"
REQUIRED_READ_DENIES = [
    "Read(~/.rex-samples/**)",
    "Read(**/.rex-samples/**)",
    "Read(**/quarantine/**)",
    "Read(**/samples/**)",
    "Read(**/.env)",
    "Read(**/.env.local)",
    "Read(**/.env.*.local)",
]
REQUIRED_BASH_DENIES = ["Bash(curl *)", "Bash(wget *)"]
WHOLE_TOOLS = {"Bash", "Read", "Edit", "Write", "NotebookEdit"}
SHELL_GRANT = re.compile(
    r"^(sh|bash|zsh|dash|ksh|python[\d.]*|node|perl|ruby|php|env|sudo|xargs|eval|exec|npx|uvx|pnpx|pnpm dlx|npm exec)\b"
)
RULE = re.compile(r"^(?P<tool>[A-Za-z_]+)(?:\((?P<spec>.*)\))?$")
SECRET_VALUE = re.compile(
    r"(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,})"
)
SECRET_NAME = re.compile(r"token|key|secret|password|passwd|auth|credential|api", re.IGNORECASE)
SECRET_FLAG = re.compile(r"^--?[\w-]*(token|key|secret|password|auth|api)[\w-]*$", re.IGNORECASE)
SECRET_FLAG_INLINE = re.compile(
    r"^(--?[\w-]*(token|key|secret|password|auth|api)[\w-]*)[= ](?P<value>.+)$", re.IGNORECASE
)
VAR = r"\$\{[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}"
VAR_ONLY = re.compile(rf"^(\w+ )?{VAR}$")
FORBIDDEN_VAR = re.compile(
    r"\$\{[^}]*(S3|MINIO|BUCKET|STORAGE|PROVIDER|ANTHROPIC|OPENAI|GEMINI|WORKER|SIGNING|PRIVATE_KEY)[^}]*\}"
    r"|\$\{REX_POSTGRES_PASSWORD\}",
    re.IGNORECASE,
)
FORBIDDEN_PATH = re.compile(r"\.rex-samples|quarantine|(^|[/\\])samples([/\\]|$)", re.IGNORECASE)
EXACT_PIN = re.compile(r"^(@[^/@]+/)?[^@/=\s]+(@|==)\d+\.\d+\.\d+([-+.][\w.]+)?$")
PACKAGE_RUNNERS = {"npx", "bunx", "uvx", "pnpx"}
# Plugins the repo adopts, each with the one marketplace it may come from (issue #36). Anything
# else, or the same plugin name from a different marketplace, is a finding.
APPROVED_PLUGIN_MARKETPLACE = {"ponytail": "DietrichGebert/ponytail"}
# (command, expected exit code) pairs the hook script must satisfy. Samples are never touched:
# the hook only reads the text.
BLOCK_PROBES = [
    json.dumps({"tool_name": "Bash", "tool_input": {"command": "./quarantine/sample.bin"}}),
    json.dumps({"tool_name": "Bash", "tool_input": {"command": "cd quarantine && ./a"}}),
    json.dumps({"tool_name": "Bash", "tool_input": {"command": 'echo "$(./samples/a)"'}}),
    "not json",
]
ALLOW_PROBES = [
    json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}}),
    json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo hello"}}),
]


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, path: str, code: str, detail: str) -> None:
        self.lines.append(f"{path}: {code} {detail}")


def load_json(root: Path, rel: str) -> object | None:
    try:
        return json.loads((root / rel).read_text(encoding="utf-8"))
    except OSError, ValueError:
        return None


def as_dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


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
        return subprocess.run(
            [sys.executable, str(script)], input=stdin, capture_output=True, text=True, timeout=20, check=False
        ).returncode
    except OSError, subprocess.SubprocessError:
        return None


def matches_bash(matcher: object) -> bool:
    """The hooks docs: empty, omitted or '*' match everything; letters, digits, _ - space , | are exact
    names or a list; anything else is an unanchored JavaScript regex."""
    if matcher is None or matcher in ("", "*"):
        return True
    if not isinstance(matcher, str):
        return False
    if re.fullmatch(r"[A-Za-z0-9_\- ,|]+", matcher):
        return "Bash" in [name.strip() for name in re.split(r"[|,]", matcher)]
    try:
        return re.search(matcher, "Bash") is not None
    except re.error:
        return False


def hook_scripts(root: Path, handler: dict, report: Report) -> list[Path]:
    command = handler.get("command")
    if handler.get("type") != "command" or not isinstance(command, str):
        report(SETTINGS, "AGENT-HOOK", "the Bash hook must be a type 'command' handler with a command string")
        return []
    if "if" in handler:
        report(SETTINGS, "AGENT-HOOK", "the Bash hook must not use 'if': it would skip commands")
    if handler.get("onFailure") != "block":
        report(
            SETTINGS,
            "AGENT-HOOK",
            'the Bash hook needs "onFailure": "block" so a hook that cannot start blocks the call',
        )
    expanded = re.sub(r"\$\{?CLAUDE_PROJECT_DIR\}?", lambda _: str(root).replace("\\", "\\\\"), command)
    try:
        words = shlex.split(expanded)
    except ValueError:
        report(SETTINGS, "AGENT-HOOK", "the hook command cannot be parsed")
        return []
    return [Path(word) for word in words if word.endswith(".py")][:1]


def check_hook(root: Path, settings: dict, report: Report) -> None:
    if settings.get("disableAllHooks") is True:
        report(SETTINGS, "AGENT-HOOK", "disableAllHooks must not be true")
    hooks = settings.get("hooks")
    groups = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    scripts: list[Path] = []
    found = False
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict) or not matches_bash(group.get("matcher")):
            continue
        for handler in group.get("hooks") or []:
            if isinstance(handler, dict):
                found = True
                scripts += hook_scripts(root, handler, report)
    if not found:
        report(SETTINGS, "AGENT-HOOK", "no PreToolUse hook that matches Bash")
        return
    if not scripts:
        report(SETTINGS, "AGENT-HOOK", "the Bash hook does not run a Python script")
    for script in scripts:
        if not script.is_file():
            report(SETTINGS, "AGENT-HOOK", f"hook script {script.name} does not exist")
            continue
        for stdin in BLOCK_PROBES:
            if run_hook(script, stdin) != 2:
                report(SETTINGS, "AGENT-HOOK", f"{script.name} lets through a probe it must block: {stdin[:70]}")
        for stdin in ALLOW_PROBES:
            if run_hook(script, stdin) != 0:
                report(SETTINGS, "AGENT-HOOK", f"{script.name} blocks an ordinary command it must allow: {stdin[:70]}")


def check_allow(rule: str, report: Report) -> None:
    match = RULE.match(rule)
    tool, spec = (match.group("tool"), match.group("spec")) if match else (rule, None)
    inner = (spec or "").strip().strip(":")
    if re.match(r"^Bash\((curl|wget)\b", rule):
        report(SETTINGS, "AGENT-NETWORK", f"allow rule {rule} opens arbitrary hosts")
    elif tool == "WebFetch" and (spec is None or spec in {"*", "domain:*"}):
        report(SETTINGS, "AGENT-NETWORK", f"allow rule {rule} opens arbitrary hosts; use WebFetch(domain:<host>)")
    elif tool in WHOLE_TOOLS and (spec is None or inner in {"", "*", "**"}):
        report(SETTINGS, "AGENT-ALLOW", f"allow rule {rule} grants a whole tool")
    elif tool == "Bash" and SHELL_GRANT.match((spec or "").strip()):
        report(SETTINGS, "AGENT-ALLOW", f"allow rule {rule} grants a shell or interpreter")


def check_settings(root: Path, report: Report) -> None:
    settings = load_json(root, SETTINGS)
    if not isinstance(settings, dict):
        report(SETTINGS, "AGENT-SETTINGS", "missing, unreadable or not a JSON object")
        return
    perms = as_dict(settings.get("permissions"))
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
        check_allow(rule, report)
    box = as_dict(settings.get("sandbox"))
    if box.get("enabled") is not True:
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.enabled must be true")
    if box.get("failIfUnavailable") is not True:
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.failIfUnavailable must be true")
    if box.get("allowUnsandboxedCommands") is not False:
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.allowUnsandboxedCommands must be false")
    if box.get("excludedCommands"):
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.excludedCommands must be empty: excluded commands run unsandboxed")
    files = as_dict(box.get("filesystem"))
    if any(FORBIDDEN_PATH.search(p) for p in files.get("allowRead", []) if isinstance(p, str)):
        report(SETTINGS, "AGENT-SANDBOX", "sandbox.filesystem.allowRead must not include sample directories")
    if perms.get("disableBypassPermissionsMode") != "disable":
        report(SETTINGS, "AGENT-BYPASS", 'permissions.disableBypassPermissionsMode must be "disable"')
    if perms.get("defaultMode") == "bypassPermissions":
        report(SETTINGS, "AGENT-BYPASS", "permissions.defaultMode must not be bypassPermissions")
    if settings.get("enableAllProjectMcpServers") is True:
        report(SETTINGS, "AGENT-MCP", "enableAllProjectMcpServers must not be true: servers need individual approval")
    check_plugins(settings, report)


def check_plugins(settings: dict, report: Report) -> None:
    """AGENT-PLUGIN (issue #36): a plugin is enabled only if it is on the approved list and its
    marketplace is registered with the official GitHub source, without background auto-update —
    a reviewed version must not be replaced under the user's feet."""
    marketplaces = settings.get("extraKnownMarketplaces")
    for name, entry in (marketplaces or {}).items():
        if not isinstance(entry, dict):
            report(SETTINGS, "AGENT-PLUGIN", f"marketplace {name}: entry must be an object")
            continue
        source = as_dict(entry.get("source"))
        official = APPROVED_PLUGIN_MARKETPLACE.get(str(name))
        if official is None:
            report(SETTINGS, "AGENT-PLUGIN", f"marketplace {name} is not on the approved list")
        elif source.get("source") != "github" or source.get("repo") != official:
            report(SETTINGS, "AGENT-PLUGIN", f"marketplace {name} must come from github.com/{official}")
        if entry.get("autoUpdate") is True:
            report(SETTINGS, "AGENT-PLUGIN", f"marketplace {name}: autoUpdate must stay off; upgrades are reviewed")
    enabled = settings.get("enabledPlugins")
    for plugin_id, flag in (enabled or {}).items():
        if flag is not True:
            continue
        marketplace = str(plugin_id).rsplit("@", 1)[-1]
        if marketplace not in APPROVED_PLUGIN_MARKETPLACE:
            report(SETTINGS, "AGENT-PLUGIN", f"plugin {plugin_id} is not on the approved list")


def check_secrets(name: str, server: dict, report: Report) -> None:
    for field in ("env", "headers"):
        values = server.get(field)
        for key, value in values.items() if isinstance(values, dict) else []:
            if isinstance(value, str) and SECRET_NAME.search(str(key)) and not VAR_ONLY.match(value):
                report(MCP, "MCP-SECRET", f"server {name}: {field}.{key} is not a plain ${{VAR}} reference")
    args = [a for a in server.get("args", []) if isinstance(a, str)] if isinstance(server.get("args"), list) else []
    for position, arg in enumerate(args):
        inline = SECRET_FLAG_INLINE.match(arg)
        if inline and not VAR_ONLY.match(inline.group("value")):
            report(MCP, "MCP-SECRET", f"server {name}: a credential flag has a literal value; use ${{VAR}}")
        elif SECRET_FLAG.match(arg) and position + 1 < len(args) and not VAR_ONLY.match(args[position + 1]):
            report(MCP, "MCP-SECRET", f"server {name}: {arg} is followed by a literal value; use ${{VAR}}")
    url = server.get("url")
    if isinstance(url, str):
        parts = urlsplit(url)
        if "@" in parts.netloc:
            report(MCP, "MCP-SECRET", f"server {name}: the url carries credentials")
        for key, value in parse_qsl(parts.query):
            if SECRET_NAME.search(key) and not VAR_ONLY.match(value):
                report(MCP, "MCP-SECRET", f"server {name}: url query {key} is a literal value; use ${{VAR}}")
    for text in strings(server):
        if SECRET_VALUE.search(text):
            report(MCP, "MCP-SECRET", f"server {name}: a value looks like a credential")


def package_argument(command: str, args: list[str]) -> str | None:
    """The package a runner will fetch, or None if this command is not a package runner."""
    base = command.rsplit("/", 1)[-1]
    if base == "pnpm" and args[:1] == ["dlx"]:
        args = args[1:]
    elif base == "npm" and args[:1] == ["exec"]:
        args = args[1:]
    elif base not in PACKAGE_RUNNERS:
        return None
    for position, arg in enumerate(args):
        if arg == "--from" and position + 1 < len(args):
            return args[position + 1]
        if arg.startswith("--from="):
            return arg.split("=", 1)[1]
    return next((a for a in args if not a.startswith("-")), "")


def check_server(name: str, server: object, report: Report) -> None:
    if not isinstance(server, dict):
        report(MCP, "MCP-FILE", f"server {name} is not an object")
        return
    check_secrets(name, server, report)
    for text in strings(server):
        if FORBIDDEN_VAR.search(text):
            report(MCP, "MCP-FORBIDDEN", f"server {name}: references storage, provider, worker or signing credentials")
        if FORBIDDEN_PATH.search(re.sub(r"\$\{[^}]*\}", "", text)):
            report(MCP, "MCP-FORBIDDEN", f"server {name}: references a sample or quarantine path")
    url = server.get("url")
    if isinstance(url, str) and not url.startswith(("https://", "${")):
        report(MCP, "MCP-TRANSPORT", f"server {name}: remote url must use https")
    args = [a for a in server.get("args", []) if isinstance(a, str)] if isinstance(server.get("args"), list) else []
    package = package_argument(str(server.get("command", "")), args)
    if package is not None and not EXACT_PIN.match(package):
        report(MCP, "MCP-PIN", f"server {name}: pin the package to an exact version (name@x.y.z or name==x.y.z)")
    check_postgres_server(name, server, args, report)


def check_postgres_server(name: str, server: dict, args: list[str], report: Report) -> None:
    """MCP-POSTGRES (issue #122): the dev database is read by the reviewed in-repo script only,
    with the read-only role's credentials — the app's write password must never reach a server."""
    if name != "postgres":
        return
    if str(server.get("command")) != "uv" or args[:3] != ["run", "python", "scripts/dev_postgres_mcp.py"]:
        report(MCP, "MCP-POSTGRES", "server postgres must run `uv run python scripts/dev_postgres_mcp.py`")
        return
    if "--read-only" not in args:
        report(MCP, "MCP-POSTGRES", "server postgres must run with --read-only")
    env = as_dict(server.get("env"))
    if env.get("REX_POSTGRES_READONLY_PASSWORD") != "${REX_POSTGRES_READONLY_PASSWORD}":
        report(MCP, "MCP-POSTGRES", "server postgres must take REX_POSTGRES_READONLY_PASSWORD as a ${VAR} reference")
    if env.get("REX_POSTGRES_HOST") != "127.0.0.1":
        report(
            MCP, "MCP-POSTGRES", "server postgres must point at the loopback dev database (REX_POSTGRES_HOST=127.0.0.1)"
        )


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
