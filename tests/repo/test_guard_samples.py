"""Red/green tests for .claude/hooks/guard_samples.py (issue #35).

The hook is a Claude Code PreToolUse hook. It reads the tool call as JSON on
stdin and must exit 2 (block) when a Bash command would execute or unpack a file
under a sample or quarantine path. Anything else exits 0. Unparseable input
blocks too: the hook fails closed.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parents[2] / ".claude" / "hooks" / "guard_samples.py"


def run_hook(payload: object | str) -> subprocess.CompletedProcess[str]:
    stdin = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run([sys.executable, str(HOOK)], input=stdin, capture_output=True, text=True, check=False)


def bash(command: str) -> dict[str, object]:
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}


BLOCKED = [
    "./quarantine/sample.bin",
    "/Users/x/REX/quarantine/sample.bin --flag",
    "~/.rex-samples/malware.exe",
    "python3 samples/dropper.py",
    "python quarantine/x.py",
    "bash ~/.rex-samples/run.sh",
    "sh -c 'quarantine/x.bin'",
    "bash -c \"python ./samples/a.py\"",
    "chmod +x quarantine/x && echo done",
    "ls && ./quarantine/x",
    "echo hi; ~/.rex-samples/x",
    "true || samples/x.sh",
    "cat x | sh quarantine/y.sh",
    "sudo quarantine/x",
    "env FOO=1 quarantine/x",
    "FOO=1 ./quarantine/x",
    "nohup quarantine/x &",
    "xargs -a list.txt ./quarantine/x",
    "unzip ~/.rex-samples/s.zip",
    "7z x quarantine/s.7z",
    "tar -xf samples/s.tar",
    "open quarantine/x.app",
    "source quarantine/env.sh",
    ". quarantine/env.sh",
    "wine quarantine/x.exe",
    "node ./samples/x.js",
    "echo $(./quarantine/x)",
    "echo `./quarantine/x`",
    "eval './quarantine/x'",
    "exec quarantine/x",
    "./QUARANTINE/x",
    "./quarantine/../quarantine/x",
    "./safe/../samples/x",
    "bash <(cat quarantine/x)",
    "docker run -v ~/.rex-samples:/s img /s/x",
    # found in review (PR #120): cd, git, quoted substitutions, unresolvable names
    "cd quarantine && ./a",
    "cd ~/.rex-samples && ./a.bin",
    "cd samples && unzip a.zip",
    "(cd quarantine && ./a)",
    'cd "quarantine" && ./a',
    "cd quarantine/ && ./a",
    "cd -- quarantine && ./a",
    "cd quarantine\n./a",
    "pushd quarantine && ./a",
    "cd q*/ && ./a",
    "cd $HOME/.rex-samples; ./a",
    "git submodule foreach ./quarantine/a",
    "git rebase --exec ./quarantine/a",
    "git bisect run ./quarantine/a",
    "git difftool --extcmd=./quarantine/a",
    "git -c core.pager=./quarantine/a log",
    "git diff --ext-diff quarantine/a",
    "git -C ~/.rex-samples clone x y",
    "git clone x quarantine/x",
    "gh pr create --body-file quarantine/x",
    "echo hi > quarantine/x",
    "cat < ~/.rex-samples/x",
    "ls >> samples/log.txt",
    "gh api repos/o/r/issues --input ~/.rex-samples/x.bin",
    'echo "$(./quarantine/a)"',
    'VAR="$(./quarantine/a)"',
    'echo "$( ./quarantine/a )"',
    'sh -c "$(cat quarantine/a)"',
    "X=quarantine; ./$X/a",
    "./Quar*/a",
    "find . -path '*quarantine*' -exec {} \\;",
    "find . -name a -execdir ./a \\;",
    "bash <<EOF\n./quarantine/x\nEOF",
    "sh <<'EOF'\n~/.rex-samples/run.sh\nEOF",
    "cat <<EOF | sh\n./samples/x\nEOF",
    "python3 - <<EOF\nimport os\nos.system('quarantine/x')\nEOF",
    "git commit -F - <<EOF\nok\nEOF\n./quarantine/x",
    "cat <<EOF\nunterminated heredoc ./quarantine/x",
]

ALLOWED = [
    "echo quarantine-policy",
    'git commit -m "docs: samples guide"',
    "git status",
    "ls docs",
    "python scripts/check_docs.py",
    "uv run --no-project python scripts/license_policy.py check",
    "echo samples",
    "grep -r quarantine docs",
    "cat README.md",
    "git log --oneline -5",
    "just --list",
    "echo 'run ./quarantine/x later'",
    "git commit -q -F - <<'EOF'\nblocks files under sample/quarantine paths\n\nCo-Authored-By: someone\nEOF",
    "cat > notes.md <<EOF\nnever run ./quarantine/x or ~/.rex-samples/y\nEOF",
    "git commit -F - <<EOF\nmention samples/ here\nEOF\ngit push",
    "mkdir -p tests/contract",
    "cat > $TMPDIR/body.md <<'EOF'\nbody text\nEOF",
    "ls > out.txt",
    "echo hi >> log.txt 2>&1",
    "uv run pytest > \"$TMPDIR/out\" 2>&1",
    "git status --short quarantine",
    "git add samples/",
    "git log --oneline -- samples",
    "git diff --output=out.patch",
    "cd docs && ls",
    "cd /Users/x/REX && git status",
    "find . -name '*.md' -type f",
    'echo "$(git rev-parse HEAD)"',
    'git commit -m "$(cat <<\'EOF\'\nfix quarantine handling\nEOF\n)"',
    "gh issue comment 1 --body 'the samples dir'",
    "gh pr comment 1 --body 'moved the `quarantine` dir and `cd` here'",
    'gh pr comment 1 --body "escaped \\`quarantine\\` and \\$(./quarantine/a) stay text"',
    "echo '$(./quarantine/a)'",
    "git commit -m 'fix `samples` handling'",
]


@pytest.mark.parametrize("command", BLOCKED)
def test_commands_that_run_or_unpack_samples_are_blocked(command: str) -> None:
    result = run_hook(bash(command))
    assert result.returncode == 2, f"{command!r} was allowed"
    assert result.stderr.startswith("guard_samples: blocked"), result.stderr


@pytest.mark.parametrize("command", ALLOWED)
def test_ordinary_commands_and_near_misses_pass(command: str) -> None:
    result = run_hook(bash(command))
    assert result.returncode == 0, f"{command!r} was blocked: {result.stderr}"


@pytest.mark.parametrize("tool", ["Read", "Edit", "Write", "Grep"])
def test_other_tools_are_left_to_the_permission_rules(tool: str) -> None:
    result = run_hook({"tool_name": tool, "tool_input": {"file_path": "quarantine/x"}})
    assert result.returncode == 0


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "not json",
        "[]",
        "null",
        "{}",
        '{"tool_name": "Bash"}',
        '{"tool_name": "Bash", "tool_input": null}',
        '{"tool_name": "Bash", "tool_input": {}}',
        '{"tool_name": "Bash", "tool_input": {"command": 5}}',
        '{"tool_name": "Bash", "tool_input": {"command": "echo \'unterminated"}}',
        '{"tool_name": "Bash", "tool_input": {"command": "sh -c \'echo \\"x\'"}}',
    ],
)
def test_input_the_hook_cannot_understand_is_blocked(payload: str) -> None:
    result = run_hook(payload)
    assert result.returncode == 2, f"{payload!r} was allowed"
    assert result.stderr.startswith("guard_samples: blocked"), result.stderr


def test_hook_never_prints_a_traceback_when_blocking() -> None:
    result = run_hook("not json")
    assert result.stderr.startswith("guard_samples: blocked")
    assert "Traceback" not in result.stderr
