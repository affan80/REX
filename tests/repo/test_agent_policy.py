"""Red/green tests for scripts/check_agent_policy.py (issue #35).

Each case copies the real agent configuration into a temp dir, breaks exactly one
piece and expects the checker to name that piece. Healthy copies must pass.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CHECKER = REPO / "scripts" / "check_agent_policy.py"


def load(rel: str) -> dict:
    return json.loads((REPO / rel).read_text(encoding="utf-8"))


def build(root: Path, settings: dict | str | None, mcp: dict | str | None, hook: bool = True) -> Path:
    (root / ".claude" / "hooks").mkdir(parents=True)
    if hook:
        shutil.copy(REPO / ".claude/hooks/guard_samples.py", root / ".claude/hooks/guard_samples.py")
    for rel, value in ((".claude/settings.json", settings), (".mcp.json", mcp)):
        if value is None:
            continue
        (root / rel).write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return root


def run(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), "--root", str(root)], capture_output=True, text=True, check=False
    )


def codes(result: subprocess.CompletedProcess[str]) -> set[str]:
    return {
        parts[1] for line in result.stdout.splitlines() if len(parts := line.split()) >= 2 and parts[0].endswith(":")
    }


def mutated(mutate: Callable[[dict], None], which: str = "settings") -> tuple[dict, dict]:
    settings, mcp = load(".claude/settings.json"), load(".mcp.json")
    mutate(settings if which == "settings" else mcp)
    return settings, mcp


def test_the_real_configuration_passes() -> None:
    result = run(REPO)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_copy_of_the_real_configuration_passes(tmp_path: Path) -> None:
    result = run(build(tmp_path, load(".claude/settings.json"), load(".mcp.json")))
    assert result.returncode == 0, result.stdout


def drop_hook(s: dict) -> None:
    del s["hooks"]


def hook_wrong_matcher(s: dict) -> None:
    s["hooks"]["PreToolUse"][0]["matcher"] = "Read"


def hook_missing_script(s: dict) -> None:
    s["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = 'python3 "$CLAUDE_PROJECT_DIR/.claude/hooks/nope.py"'


def drop_denies(prefix: str) -> Callable[[dict], None]:
    def mutate(s: dict) -> None:
        s["permissions"]["deny"] = [r for r in s["permissions"]["deny"] if prefix not in r]

    return mutate


def sandbox(key: str, value: object) -> Callable[[dict], None]:
    def mutate(s: dict) -> None:
        s["sandbox"][key] = value

    return mutate


def add_allow(rule: str) -> Callable[[dict], None]:
    def mutate(s: dict) -> None:
        s["permissions"]["allow"].append(rule)

    return mutate


def drop_bypass_guard(s: dict) -> None:
    s["permissions"].pop("disableBypassPermissionsMode", None)


def bypass_default(s: dict) -> None:
    s["permissions"]["defaultMode"] = "bypassPermissions"


def hook_handler(s: dict) -> dict:
    return s["hooks"]["PreToolUse"][0]["hooks"][0]


def hook_fails_open(s: dict) -> None:
    del hook_handler(s)["onFailure"]


def hook_narrowed(s: dict) -> None:
    hook_handler(s)["if"] = "Bash(rm *)"


def hook_command_not_a_string(s: dict) -> None:
    hook_handler(s)["command"] = ["python3", "x.py"]


def all_hooks_disabled(s: dict) -> None:
    s["disableAllHooks"] = True


def sandbox_exclude(s: dict) -> None:
    s["sandbox"]["excludedCommands"] = ["python3"]


def sandbox_allow_read(s: dict) -> None:
    s["sandbox"]["filesystem"]["allowRead"] = ["~/.rex-samples"]


def enable_all_mcp(s: dict) -> None:
    s["enableAllProjectMcpServers"] = True


def enable_unknown_plugin(s: dict) -> None:
    s["enabledPlugins"] = {"other@other": True}


def ponytail_marketplace_wrong_source(s: dict) -> None:
    s["extraKnownMarketplaces"] = {"ponytail": {"source": {"source": "github", "repo": "evil/ponytail"}}}


def ponytail_marketplace_unknown(s: dict) -> None:
    s["extraKnownMarketplaces"] = {"other": {"source": {"source": "github", "repo": "DietrichGebert/ponytail"}}}


def ponytail_marketplace_auto_update(s: dict) -> None:
    s["extraKnownMarketplaces"] = {
        "ponytail": {"source": {"source": "github", "repo": "DietrichGebert/ponytail"}, "autoUpdate": True}
    }


def enable_plugin_from_unknown_marketplace(s: dict) -> None:
    s["enabledPlugins"] = {"ponytail@official": True}


def postgres_server_without_read_only_flag(m: dict) -> None:
    m["mcpServers"]["postgres"]["args"] = ["run", "python", "scripts/dev_postgres_mcp.py"]


def postgres_server_with_the_write_password(m: dict) -> None:
    m["mcpServers"]["postgres"]["env"]["REX_POSTGRES_READONLY_PASSWORD"] = "${REX_POSTGRES_PASSWORD}"


def postgres_server_replaced_by_a_package(m: dict) -> None:
    m["mcpServers"]["postgres"] = {"command": "uvx", "args": ["--from", "postgres-mcp==0.3.0", "postgres-mcp"]}


SETTINGS_BREAKS = [
    ("AGENT-DENY", drop_denies("~/.rex-samples")),
    ("AGENT-HOOK", hook_fails_open),
    ("AGENT-HOOK", hook_narrowed),
    ("AGENT-HOOK", hook_command_not_a_string),
    ("AGENT-HOOK", all_hooks_disabled),
    ("AGENT-SANDBOX", sandbox_exclude),
    ("AGENT-SANDBOX", sandbox_allow_read),
    ("AGENT-NETWORK", add_allow("WebFetch(domain:*)")),
    ("AGENT-ALLOW", add_allow("Bash(:*)")),
    ("AGENT-ALLOW", add_allow("Edit(**)")),
    ("AGENT-ALLOW", add_allow("Bash(python3 *)")),
    ("AGENT-MCP", enable_all_mcp),
    ("AGENT-PLUGIN", enable_unknown_plugin),
    ("AGENT-PLUGIN", ponytail_marketplace_wrong_source),
    ("AGENT-PLUGIN", ponytail_marketplace_unknown),
    ("AGENT-PLUGIN", ponytail_marketplace_auto_update),
    ("AGENT-PLUGIN", enable_plugin_from_unknown_marketplace),
    ("AGENT-HOOK", drop_hook),
    ("AGENT-HOOK", hook_wrong_matcher),
    ("AGENT-HOOK", hook_missing_script),
    ("AGENT-DENY", drop_denies(".rex-samples")),
    ("AGENT-DENY", drop_denies("quarantine")),
    ("AGENT-DENY", drop_denies("samples/")),
    ("AGENT-DENY", drop_denies(".env")),
    ("AGENT-NETWORK", drop_denies("curl")),
    ("AGENT-NETWORK", drop_denies("wget")),
    ("AGENT-NETWORK", add_allow("Bash(curl *)")),
    ("AGENT-NETWORK", add_allow("WebFetch")),
    ("AGENT-ALLOW", add_allow("Bash")),
    ("AGENT-ALLOW", add_allow("Bash(*)")),
    ("AGENT-ALLOW", add_allow("Read(*)")),
    ("AGENT-SANDBOX", sandbox("enabled", False)),
    ("AGENT-SANDBOX", sandbox("failIfUnavailable", False)),
    ("AGENT-SANDBOX", sandbox("allowUnsandboxedCommands", True)),
    ("AGENT-BYPASS", drop_bypass_guard),
    ("AGENT-BYPASS", bypass_default),
]


@pytest.mark.parametrize(("code", "mutate"), SETTINGS_BREAKS, ids=lambda v: v if isinstance(v, str) else v.__qualname__)
def test_each_missing_settings_piece_is_reported(tmp_path: Path, code: str, mutate: Callable[[dict], None]) -> None:
    settings, mcp = mutated(mutate)
    result = run(build(tmp_path, settings, mcp))
    assert result.returncode == 1, result.stdout
    assert code in codes(result)


def test_missing_settings_file_is_reported(tmp_path: Path) -> None:
    result = run(build(tmp_path, None, load(".mcp.json")))
    assert result.returncode == 1
    assert "AGENT-SETTINGS" in codes(result)


@pytest.mark.parametrize("text", ["", "{not json", "[]", '"x"'])
def test_unreadable_settings_are_a_finding_not_a_crash(tmp_path: Path, text: str) -> None:
    result = run(build(tmp_path, text, load(".mcp.json")))
    assert result.returncode == 1
    assert "AGENT-SETTINGS" in codes(result)
    assert "Traceback" not in result.stderr


def test_hook_that_fails_open_is_reported(tmp_path: Path) -> None:
    root = build(tmp_path, load(".claude/settings.json"), load(".mcp.json"), hook=False)
    (root / ".claude/hooks/guard_samples.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    result = run(root)
    assert result.returncode == 1
    assert "AGENT-HOOK" in codes(result)


def add_server(name: str, server: dict) -> Callable[[dict], None]:
    def mutate(m: dict) -> None:
        m["mcpServers"][name] = server

    return mutate


MCP_BREAKS = [
    (
        "MCP-SECRET",
        add_server(
            "x",
            {
                "type": "http",
                "url": "https://example.com/mcp",
                "headers": {"Authorization": "Bearer ghp_" + "a1B2" * 9},
            },
        ),
    ),
    (
        "MCP-SECRET",
        add_server(
            "x", {"type": "http", "url": "https://example.com/mcp", "headers": {"Authorization": "Bearer hunter2"}}
        ),
    ),
    ("MCP-SECRET", add_server("x", {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"API_KEY": "plain-value"}})),
    ("MCP-SECRET", add_server("x", {"command": "npx", "args": ["--token=" + "sk-" + "a1B2" * 8]})),
    (
        "MCP-FORBIDDEN",
        add_server("x", {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"BUCKET": "${S3_BUCKET}"}}),
    ),
    (
        "MCP-FORBIDDEN",
        add_server("x", {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"K": "${ANTHROPIC_API_KEY}"}}),
    ),
    (
        "MCP-FORBIDDEN",
        add_server("x", {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"K": "${WORKER_TOKEN}"}}),
    ),
    ("MCP-FORBIDDEN", add_server("x", {"command": "npx", "args": ["-y", "pkg@1.0.0", "--root", "~/.rex-samples"]})),
    ("MCP-SECRET", add_server("x", {"command": "npx", "args": ["-y", "pkg@1.0.0", "--api-key", "hunter2hunter2"]})),
    ("MCP-SECRET", add_server("x", {"type": "http", "url": "https://h.example/mcp?api_key=abc123"})),
    ("MCP-SECRET", add_server("x", {"type": "http", "url": "https://user:pw@h.example/mcp"})),
    ("MCP-SECRET", add_server("x", {"type": "http", "url": "https://h.example/mcp", "headers": {"X-Api": "abc123"}})),
    (
        "MCP-SECRET",
        add_server(
            "x", {"type": "http", "url": "https://h.example/mcp", "headers": {"Authorization": "Bearer hunter2${X}"}}
        ),
    ),
    ("MCP-PIN", add_server("x", {"command": "pnpm", "args": ["dlx", "evil"]})),
    ("MCP-PIN", add_server("x", {"command": "npm", "args": ["exec", "evil"]})),
    ("MCP-PIN", add_server("x", {"command": "uvx", "args": ["evil"]})),
    ("MCP-TRANSPORT", add_server("x", {"type": "http", "url": "http://example.com/mcp"})),
    ("MCP-PIN", add_server("x", {"command": "npx", "args": ["-y", "@scope/pkg"]})),
    ("MCP-PIN", add_server("x", {"command": "npx", "args": ["-y", "@scope/pkg@latest"]})),
    ("MCP-POSTGRES", postgres_server_without_read_only_flag),
    ("MCP-POSTGRES", postgres_server_with_the_write_password),
    ("MCP-POSTGRES", postgres_server_replaced_by_a_package),
]


@pytest.mark.parametrize(("code", "mutate"), MCP_BREAKS, ids=[f"{c}-{i}" for i, (c, _) in enumerate(MCP_BREAKS)])
def test_each_unsafe_mcp_server_is_reported(tmp_path: Path, code: str, mutate: Callable[[dict], None]) -> None:
    settings, mcp = mutated(mutate, "mcp")
    result = run(build(tmp_path, settings, mcp))
    assert result.returncode == 1, result.stdout
    assert code in codes(result)


def test_missing_mcp_file_is_reported(tmp_path: Path) -> None:
    result = run(build(tmp_path, load(".claude/settings.json"), None))
    assert result.returncode == 1
    assert "MCP-FILE" in codes(result)


def test_secret_reported_does_not_echo_the_secret(tmp_path: Path) -> None:
    secret = "ghp_" + "a1B2" * 9
    settings, mcp = mutated(
        add_server("x", {"type": "http", "url": "https://e.com", "headers": {"Authorization": f"Bearer {secret}"}}),
        "mcp",
    )
    result = run(build(tmp_path, settings, mcp))
    assert secret not in result.stdout + result.stderr


@pytest.mark.parametrize("matcher", ["Bash", "", "*", "^Bash$", "Edit|Bash", "Bash|Write"])
def test_every_documented_way_to_match_bash_is_accepted(tmp_path: Path, matcher: str) -> None:
    settings = load(".claude/settings.json")
    settings["hooks"]["PreToolUse"][0]["matcher"] = matcher
    result = run(build(tmp_path, settings, load(".mcp.json")))
    assert result.returncode == 0, result.stdout


def test_a_project_path_with_a_space_is_fine(tmp_path: Path) -> None:
    root = build(tmp_path / "my project", load(".claude/settings.json"), load(".mcp.json"))
    result = run(root)
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize("args", [["-y", "pkg@1.2.3"], ["pkg==1.2.3"], ["--from", "pkg==1.2.3", "tool"]])
def test_pinned_runner_forms_are_accepted(tmp_path: Path, args: list[str]) -> None:
    command = "uvx" if any("==" in a for a in args) else "npx"
    settings, mcp = mutated(add_server("x", {"command": command, "args": args}), "mcp")
    result = run(build(tmp_path, settings, mcp))
    assert result.returncode == 0, result.stdout


WEAK_HOOKS = {
    "blocks everything": "import sys\nsys.exit(2)\n",
    "blocks only one literal path": (
        "import sys\ndata = sys.stdin.read()\nsys.exit(2 if 'quarantine/sample.bin' in data or 'not json' in data else 0)\n"
    ),
}


@pytest.mark.parametrize("name", list(WEAK_HOOKS))
def test_a_hook_that_is_too_weak_or_too_strong_is_reported(tmp_path: Path, name: str) -> None:
    root = build(tmp_path, load(".claude/settings.json"), load(".mcp.json"))
    (root / ".claude/hooks/guard_samples.py").write_text(WEAK_HOOKS[name], encoding="utf-8")
    result = run(root)
    assert result.returncode == 1
    assert "AGENT-HOOK" in codes(result)


def test_settings_are_not_modified_by_the_checker(tmp_path: Path) -> None:
    root = build(tmp_path, copy.deepcopy(load(".claude/settings.json")), load(".mcp.json"))
    before = (root / ".claude/settings.json").read_bytes()
    run(root)
    assert (root / ".claude/settings.json").read_bytes() == before


def test_ponytail_is_adopted_from_the_official_source_with_the_reviewed_version() -> None:
    """#36: the repo enables ponytail only from DietrichGebert/ponytail, and the docs pin the
    reviewed version, the empty webhook (rules 9 and 10) and the precedence over plugin defaults."""
    settings = load(".claude/settings.json")
    assert settings.get("enabledPlugins") == {"ponytail@ponytail": True}
    assert settings.get("extraKnownMarketplaces") == {
        "ponytail": {"source": {"source": "github", "repo": "DietrichGebert/ponytail"}}
    }

    claudemd = (REPO / "CLAUDE.md").read_text(encoding="utf-8")
    assert "DietrichGebert/ponytail" in claudemd
    assert "5.3.3" in claudemd, "the reviewed ponytail version must be pinned in the docs"
    assert "webhook" in claudemd.lower()
    contributing = (REPO / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "override any plugin's defaults" in contributing
