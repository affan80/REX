"""Coverage reporting works and measures what it should (issue #19).

Most of REX's scripts are tested by running them as subprocesses, so a coverage setup that only measures
the test process would report them as untested. This runs a small slice of the real suite under pytest-cov
with the repository's own configuration and reads the XML report.
"""

from __future__ import annotations

import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def run_slice(tmp_path: Path, *selection: str) -> ET.Element:
    report = tmp_path / "coverage.xml"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            *(selection or ("tests/repo/test_ci_changes.py", "-k", "stack")),
            "-q",
            "-p",
            "no:cacheprovider",
            "--cov",
            f"--cov-report=xml:{report}",
            "--cov-report=",
        ],
        cwd=REPO,
        env={
            "COVERAGE_FILE": str(tmp_path / ".coverage"),
            "PATH": str(Path(sys.executable).parent),
            "HOME": str(tmp_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return ET.parse(report).getroot()


def line_rate(root: ET.Element, filename: str) -> float:
    matches = [c for c in root.iter("class") if c.get("filename", "").endswith(filename)]
    assert matches, f"{filename} is missing from the coverage report: it is not being measured"
    return float(matches[0].get("line-rate", "0"))


def test_a_coverage_report_is_written_for_the_repository_sources(tmp_path: Path) -> None:
    root = run_slice(tmp_path)
    assert root.tag == "coverage"
    assert float(root.get("line-rate", "0")) > 0


def test_scripts_run_as_subprocesses_are_measured(tmp_path: Path) -> None:
    root = run_slice(tmp_path)
    assert line_rate(root, "ci_changes.py") > 0.5, "subprocess coverage is not configured"


def test_generated_code_is_not_counted(tmp_path: Path) -> None:
    # This slice imports the generated models, so they would appear if they were measured.
    root = run_slice(tmp_path, "tests/contract", "tests/repo/test_ci_changes.py", "-k", "stack or agrees")
    names = [c.get("filename", "") for c in root.iter("class")]
    assert not any("rex_contracts" in n for n in names), "generated contract code would skew the numbers"
