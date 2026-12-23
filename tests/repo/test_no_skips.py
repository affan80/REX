"""CI must never pass with a skipped test (#134 follow-up to PR #145).

PR #145's CI passed with `1 skipped`: the real tool download test needs REX_NETWORK_TESTS=1, which CI never set,
and the stack tests needed REX_STACK_TESTS=1, which CI set only for some changes. With REX_FAIL_ON_SKIP=1 (set in
CI) the root conftest.py turns any skip into a failed run that names the test and its reason.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
SKIPPING = """import pytest


def test_runs() -> None:
    assert True


@pytest.mark.skipif(True, reason="needs something this machine lacks")
def test_skipped() -> None:
    assert True
"""


def pytest_in(tmp_path: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    shutil.copy(REPO / "conftest.py", tmp_path / "conftest.py")
    (tmp_path / "test_example.py").write_text(SKIPPING, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tmp_path)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        env={"PATH": str(Path(sys.executable).parent), "HOME": str(tmp_path), **env},
        check=False,
    )


def test_a_skip_fails_the_run_when_skips_are_not_allowed(tmp_path: Path) -> None:
    result = pytest_in(tmp_path, {"REX_FAIL_ON_SKIP": "1"})
    assert result.returncode != 0, result.stdout
    assert "REX-SKIP" in result.stdout
    assert "test_skipped" in result.stdout and "needs something this machine lacks" in result.stdout


def test_a_skip_is_allowed_on_a_developer_machine(tmp_path: Path) -> None:
    result = pytest_in(tmp_path, {})
    assert result.returncode == 0, result.stdout
    assert "1 skipped" in result.stdout


def test_a_failure_is_still_a_failure(tmp_path: Path) -> None:
    shutil.copy(REPO / "conftest.py", tmp_path / "conftest.py")
    (tmp_path / "test_bad.py").write_text("def test_bad() -> None:\n    assert False\n", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tmp_path)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        env={"PATH": str(Path(sys.executable).parent), "HOME": str(tmp_path), "REX_FAIL_ON_SKIP": "1"},
        check=False,
    )
    assert result.returncode == 1


def test_ci_runs_every_python_test_and_forbids_skips() -> None:
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    step = next(s for s in workflow["jobs"]["python"]["steps"] if "just test-py" in str(s.get("run", "")))
    env = step.get("env", {})
    assert env.get("REX_FAIL_ON_SKIP") == "1"
    assert env.get("REX_NETWORK_TESTS") == "1"
    assert env.get("REX_STACK_TESTS") == "1"  # always: a skipped stack test is a skipped test


def test_a_skip_still_fails_the_run_when_tests_run_in_parallel(tmp_path: Path) -> None:
    """`just test-py` runs the suite on several workers (pytest-xdist); the skip guard must see their skips."""
    shutil.copy(REPO / "conftest.py", tmp_path / "conftest.py")
    (tmp_path / "test_example.py").write_text(SKIPPING, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "2", str(tmp_path)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        env={"PATH": str(Path(sys.executable).parent), "HOME": str(tmp_path), "REX_FAIL_ON_SKIP": "1"},
        check=False,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "REX-SKIP test_example.py::test_skipped" in result.stdout


def test_the_python_suite_runs_in_parallel() -> None:
    recipe = (REPO / "justfile").read_text(encoding="utf-8").split("test-py:", 1)[1].split("\n\n", 1)[0]
    assert "-n auto" in recipe and "--dist loadfile" in recipe
