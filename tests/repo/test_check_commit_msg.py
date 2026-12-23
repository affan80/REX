"""`scripts/check_commit_msg.py`: commit messages follow Conventional Commits 1.0.0 (issue #33, CONTRIBUTING.md §4).

The commit-msg hook runs it on every commit, so a bad subject is caught before it is pushed, not when the pull request
title is reviewed.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_commit_msg.py"
spec = importlib.util.spec_from_file_location("check_commit_msg", SCRIPT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules["check_commit_msg"] = mod
spec.loader.exec_module(mod)


@pytest.mark.parametrize(
    "message",
    [
        "feat: add the notes resource",
        "fix(api): return 404 for a missing note",
        "feat!: drop the v0 routes",
        "docs(adr)!: supersede ADR-0006",
        "chore(deps): bump ruff to 0.17.6",
        "ci: lint every TypeScript package (#20) (#153)",
        "revert: feat: add the notes resource",
        "build: pin uv 0.13.12",
        "perf: index notes by project",
        "refactor: move pagination into the service kit",
        "test: cover the leak between transactions",
        "feat: subject\n\nBody text that explains why.\n\nCloses #2\n",
        "feat: subject\n\nBREAKING CHANGE: the cursor format changed\n",
        "feat: subject\n# Please enter the commit message for your changes.\n# Lines starting with '#' are ignored\n",
        "fixup! feat: add the notes resource",
        "squash! fix(api): return 404",
        "amend! docs: fix a link",
        "Merge branch 'dev' into feat/89-cli",
        'Revert "feat: add the notes resource"',
    ],
)
def test_a_conventional_message_is_accepted(message: str) -> None:
    assert mod.problems(message) == []


@pytest.mark.parametrize(
    ("message", "why"),
    [
        ("update stuff", "no type"),
        ("Feat: add notes", "type must be lower case"),
        ("feature: add notes", "unknown type"),
        ("style: apply ruff format", "not a type in CONTRIBUTING.md"),
        ("feat:add notes", "no space after the colon"),
        ("feat: ", "empty description"),
        ("feat():  add notes", "empty scope"),
        ("feat(api) : add notes", "space before the colon"),
        ("feat: " + "x" * 100, "subject longer than 100 characters"),
        ("feat: subject\nbody without a blank line", "no blank line after the subject"),
        ("", "empty message"),
        ("# only comments\n\n", "empty message"),
        ("feat: add notes.", "description ends with a full stop"),
    ],
)
def test_a_non_conventional_message_is_refused(message: str, why: str) -> None:
    assert mod.problems(message), why


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_the_cli_reads_the_message_file_git_passes(tmp_path: Path) -> None:
    good = tmp_path / "COMMIT_EDITMSG"
    good.write_text("docs: explain the hooks\n", encoding="utf-8")
    assert run(str(good)).returncode == 0
    bad = tmp_path / "BAD_MSG"
    bad.write_text("wip\n", encoding="utf-8")
    done = run(str(bad))
    assert done.returncode == 1
    assert "COMMIT-MSG" in done.stderr and "conventionalcommits.org" in done.stderr


def test_an_unreadable_file_is_an_error_not_a_pass(tmp_path: Path) -> None:
    assert run(str(tmp_path / "missing")).returncode == 2


def test_the_types_are_the_ones_contributing_lists() -> None:
    text = (REPO / "CONTRIBUTING.md").read_text(encoding="utf-8")
    line = next(line for line in text.splitlines() if line.startswith("`<type>` is one of"))
    listed = set(re.findall(r"`([a-z]+)`", line))
    assert listed == set(mod.TYPES)
