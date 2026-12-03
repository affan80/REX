"""Regression tests for dependency vulnerability scanning (issue #22): a known-vulnerable pin fails the scan.

These run the real pinned osv-scanner through `scripts/osv_scanner.py` against throwaway directories. They need
network access to the OSV database. Locally they skip when the binary is not installed
(`python3 scripts/osv_scanner.py install`); in CI a missing binary is a failure.
"""

from __future__ import annotations

import datetime
import importlib.util
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "osv_scanner.py"
SPEC = importlib.util.spec_from_file_location("rex_osv_scanner", SCRIPT)
assert SPEC and SPEC.loader
osv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(osv)

pytestmark = pytest.mark.skipif(
    not osv.binary_path(REPO).exists() and not os.environ.get("CI"),
    reason="osv-scanner is not installed: run `python3 scripts/osv_scanner.py install` (CI requires it)",
)

# A release of requests with published advisories, and one of six that has none known.
VULNERABLE = "requests==2.19.0\n"
CLEAN = "six==1.17.0\n"


def run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "scan", "--root", str(root), *args], capture_output=True, text=True, check=False
    )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / ".tools").symlink_to(REPO / ".tools")
    return tmp_path


def test_a_vulnerable_pin_fails_the_scan(project: Path) -> None:
    (project / "requirements.txt").write_text(VULNERABLE, encoding="utf-8")
    result = run(project)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "requests" in result.stdout + result.stderr


def test_a_clean_pin_passes(project: Path) -> None:
    (project / "requirements.txt").write_text(CLEAN, encoding="utf-8")
    result = run(project)
    assert result.returncode == 0, result.stdout + result.stderr


def advisory_ids(project: Path) -> list[str]:
    out = subprocess.run(
        [str(osv.binary_path(REPO)), "scan", "source", "--format", "json", "-L", str(project / "requirements.txt")],
        capture_output=True,
        text=True,
        check=False,
    )
    data = json.loads(out.stdout)
    return sorted({v["id"] for r in data["results"] for p in r["packages"] for v in p["vulnerabilities"]})


def ignore_config(ids: list[str], until: datetime.date) -> str:
    return "".join(
        f'[[IgnoredVulns]]\nid = "{i}"\nignoreUntil = {until.isoformat()}\nreason = "test: accepted for this fixture"\n\n'
        for i in ids
    )


def test_an_ignore_with_a_reason_and_an_expiry_silences_a_finding(project: Path) -> None:
    (project / "requirements.txt").write_text(VULNERABLE, encoding="utf-8")
    ids = advisory_ids(project)
    assert ids
    (project / "osv-scanner.toml").write_text(
        ignore_config(ids, datetime.date.today() + datetime.timedelta(days=30)), encoding="utf-8"
    )
    assert run(project).returncode == 0


def test_an_expired_ignore_fails_the_scan_again(project: Path) -> None:
    (project / "requirements.txt").write_text(VULNERABLE, encoding="utf-8")
    ids = advisory_ids(project)
    (project / "osv-scanner.toml").write_text(
        ignore_config(ids, datetime.date.today() - datetime.timedelta(days=1)), encoding="utf-8"
    )
    assert run(project).returncode == 1, "an ignore that has expired must stop hiding the finding"


def test_the_repository_ignore_file_demands_a_reason_and_an_expiry() -> None:
    config = tomllib.loads((REPO / "osv-scanner.toml").read_text(encoding="utf-8"))
    today = datetime.date.today()
    for entry in config.get("IgnoredVulns", []):
        assert entry.get("reason", "").strip(), f"{entry.get('id')} has no reason"
        until = entry.get("ignoreUntil")
        assert isinstance(until, datetime.date | datetime.datetime), f"{entry.get('id')} has no expiry"
        until_date = until.date() if isinstance(until, datetime.datetime) else until
        assert until_date <= today + datetime.timedelta(days=183), (
            f"{entry.get('id')}: an ignore may last at most six months"
        )


def test_the_repositorys_own_lockfiles_have_no_known_vulnerabilities() -> None:
    result = run(REPO)
    assert result.returncode == 0, result.stdout + result.stderr
