"""Security regression tests for untrusted pull request title validation."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_pr_title.py"


def run(title: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        env={"PATH": os.environ["PATH"], "PR_TITLE": title},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


def test_accepts_conventional_commit_titles() -> None:
    for title in (
        "feat(api): add assessment endpoint",
        "fix: reject expired execution permits",
        "ci(workflows): validate pull request titles",
        "docs: clarify private vulnerability reporting",
        "revert!: remove unsafe default",
    ):
        result = run(title)
        assert result.returncode == 0, result.stdout + result.stderr


def test_rejects_invalid_or_hostile_titles() -> None:
    for title in (
        "",
        "Add feature",
        "Feat(api): uppercase type",
        "feat(api): add feature.",
        "feat(api): ",
        "feat(api): add feature\nrun arbitrary command",
        "feat(api): " + "x" * 100,
        "$(touch /tmp/pwned)",
    ):
        result = run(title)
        assert result.returncode == 1
        assert "PR-TITLE invalid" in result.stdout


def test_title_is_not_interpreted_as_shell_code(tmp_path: Path) -> None:
    marker = tmp_path / "should-not-exist"
    result = run(f"feat: $(touch {marker})")
    assert result.returncode == 1
    assert not marker.exists()
