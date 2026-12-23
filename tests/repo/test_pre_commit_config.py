"""The pre-commit configuration is valid, as judged by pre-commit itself (issue #21)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CONFIG = REPO / ".pre-commit-config.yaml"


def test_pre_commit_accepts_the_configuration() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "pre_commit", "validate-config", str(CONFIG)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_secret_scan_runs_on_every_commit_with_the_pinned_scanner() -> None:
    config = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    hooks = [hook for repo in config["repos"] for hook in repo["hooks"]]
    gitleaks = [hook for hook in hooks if hook["id"] == "gitleaks"]
    assert len(gitleaks) == 1
    hook = gitleaks[0]
    assert hook["entry"] == "python3 scripts/gitleaks.py staged"
    assert hook["pass_filenames"] is False and hook["always_run"] is True
    assert "--no-verify" not in CONFIG.read_text(encoding="utf-8")


# Issue #33: the hooks mirror CI's checks, with the same pinned tools, so a commit that passes them passes CI's lint.


def config() -> dict:
    return yaml.safe_load(CONFIG.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def hooks_by_id() -> dict[str, dict]:
    return {hook["id"]: hook for repo in config()["repos"] for hook in repo["hooks"]}


def test_install_sets_up_the_commit_message_and_push_hooks_too() -> None:
    assert config()["default_install_hook_types"] == ["pre-commit", "commit-msg", "pre-push"]


@pytest.mark.parametrize(
    ("hook_id", "command"),
    [
        ("ruff-check", "uv run ruff check --force-exclude"),
        ("ruff-format", "uv run ruff format --check --force-exclude"),
        ("workspace-imports", "uv run python scripts/workspace.py imports"),
        ("oxlint", "pnpm -r --if-present run lint"),
        ("conventional-commit", "python3 scripts/check_commit_msg.py"),
        ("guards", "just guards"),
    ],
)
def test_each_check_runs_the_command_ci_runs_with_the_pinned_tools(hook_id: str, command: str) -> None:
    hook = hooks_by_id()[hook_id]
    assert hook["entry"].endswith(command), hook["entry"]
    if not command.startswith("python3 scripts/check_commit_msg"):
        assert hook["entry"].startswith("python3 scripts/bootstrap_tools.py run -- "), (
            "pinned tools, not whatever is on PATH"
        )


def test_the_stages_are_commit_message_and_push_where_they_belong() -> None:
    hooks = hooks_by_id()
    assert hooks["conventional-commit"]["stages"] == ["commit-msg"]
    assert hooks["guards"]["stages"] == ["pre-push"]
    for hook_id in ("gitleaks", "repo-files", "ruff-check", "ruff-format", "workspace-imports", "oxlint"):
        assert hooks[hook_id].get("stages", ["pre-commit"]) == ["pre-commit"], hook_id


def test_no_hook_uses_the_deprecated_system_language() -> None:
    assert {hook["language"] for hook in hooks_by_id().values()} == {"unsupported"}


def run_hook(hook_id: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pre_commit", "run", hook_id, *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_commit_message_hook_refuses_a_bad_message_and_accepts_a_good_one(tmp_path: Path) -> None:
    bad, good = tmp_path / "bad", tmp_path / "good"
    bad.write_text("wip\n", encoding="utf-8")
    good.write_text("chore: add the commit-msg hook\n", encoding="utf-8")
    refused = run_hook("conventional-commit", "--hook-stage", "commit-msg", "--commit-msg-filename", str(bad))
    assert refused.returncode == 1 and "COMMIT-MSG" in refused.stdout
    accepted = run_hook("conventional-commit", "--hook-stage", "commit-msg", "--commit-msg-filename", str(good))
    assert accepted.returncode == 0, accepted.stdout


@pytest.fixture
def scratch() -> Iterator[Path]:
    # Inside the repository so ruff picks up its configuration; never committed (removed afterwards).
    folder = Path(tempfile.mkdtemp(prefix="precommit-", dir=REPO / "tests" / "repo"))
    try:
        yield folder
    finally:
        shutil.rmtree(folder)


def test_the_format_hook_fails_on_unformatted_python(scratch: Path) -> None:
    ugly = scratch / "ugly.py"
    ugly.write_text("x  =  {  'a':1 }\n", encoding="utf-8")
    done = run_hook("ruff-format", "--files", str(ugly.relative_to(REPO)))
    assert done.returncode == 1, done.stdout
    assert "would be reformatted" in done.stdout
    ugly.write_text('x = {"a": 1}\n', encoding="utf-8")
    assert run_hook("ruff-format", "--files", str(ugly.relative_to(REPO))).returncode == 0


def test_the_lint_hook_fails_on_a_python_lint_error(scratch: Path) -> None:
    bad = scratch / "bad.py"
    bad.write_text("import os\n", encoding="utf-8")  # unused import (F401)
    done = run_hook("ruff-check", "--files", str(bad.relative_to(REPO)))
    assert done.returncode == 1 and "F401" in done.stdout, done.stdout
