"""`scripts/gen_openapi.py` writes docs/api/openapi.json from the reference service and fails when it is stale (#86)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "gen_openapi.py"


def run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args], capture_output=True, text=True, check=False
    )


def test_the_committed_document_is_current() -> None:
    done = run(REPO, "--check")
    assert done.returncode == 0, done.stdout + done.stderr


def test_generation_is_deterministic_and_check_detects_staleness(tmp_path: Path) -> None:
    (tmp_path / "docs" / "api").mkdir(parents=True)
    assert run(tmp_path).returncode == 0
    target = tmp_path / "docs" / "api" / "openapi.json"
    first = target.read_text(encoding="utf-8")
    assert json.loads(first)["info"]["title"] == "REX API"
    run(tmp_path)
    assert target.read_text(encoding="utf-8") == first
    assert run(tmp_path, "--check").returncode == 0
    target.write_text(first.replace('"REX API"', '"Edited by hand"'), encoding="utf-8")
    stale = run(tmp_path, "--check")
    assert stale.returncode == 1 and "OPENAPI-STALE" in stale.stdout + stale.stderr
    shutil.rmtree(tmp_path / "docs")
    assert run(tmp_path, "--check").returncode == 1  # a missing document is stale too
