"""The pre-commit configuration is valid, as judged by pre-commit itself (issue #21)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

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
