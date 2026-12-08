"""Regression tests for the Semgrep custom rules (issue #25, hard rules 2, 9, 11).

Each rule under ``.semgrep/rules/`` has a positive fixture (the rule MUST fire) and a
negative fixture (the rule MUST NOT fire) under ``tests/security/semgrep/fixtures/``.
This module runs the real Semgrep CLI (via ``uvx``) against each fixture and asserts the
expected match count.

Semgrep CE is LGPL-2.1, covered by the dev-tool exception in ``docs/security/dependency-licenses.md``:
it runs as a separate process and is never linked into or distributed with REX. Locally the
tests skip when ``uvx`` cannot install semgrep; in CI they are required.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
RULES_DIR = REPO / ".semgrep" / "rules"
FIXTURES_DIR = REPO / "tests" / "security" / "semgrep" / "fixtures"
# semgrep 1.188.0 crashes on Python 3.15 (engine killed, thread-creation failure in the
# OCaml runtime); 1.67.0 is the latest release that runs cleanly on 3.15.2. Both are LGPL-2.1
# (dev-tool exception). Update only after confirming the crash is fixed upstream.
SEMGREP_VERSION = "1.67.0"


def _uvx_cmd() -> list[str] | None:
    """Return the semgrep command via uvx, or None if uvx is not on PATH.

    The Python version is pinned to 3.12 for the semgrep tool env: semgrep's OCaml core
    has a thread-creation crash on Python 3.15. uvx defaults to the system Python, which
    on REX CI is 3.15.2, so --python 3.12 is required for the semgrep process to start.
    """
    uvx = shutil.which("uvx") or shutil.which("uv")
    if uvx is None:
        return None
    if Path(uvx).name == "uv":
        return [uvx, "tool", "run", "--from", f"semgrep=={SEMGREP_VERSION}", "--python", "3.12", "semgrep"]
    return [uvx, "--from", f"semgrep=={SEMGREP_VERSION}", "--python", "3.12", "semgrep"]


@pytest.fixture(scope="module")
def semgrep() -> list[str]:
    """The semgrep command (via uvx). Skipped if uvx is unavailable."""
    cmd = _uvx_cmd()
    if cmd is None:
        if os.environ.get("CI"):
            pytest.fail("uvx/uv not found on PATH in CI environment")
        pytest.skip("uvx/uv not found: install uv to run Semgrep rule tests")
    probe = subprocess.run(cmd + ["--version"], capture_output=True, text=True, timeout=180, check=False)
    if probe.returncode != 0:
        if os.environ.get("CI"):
            pytest.fail(f"semgrep did not start in CI: {probe.stderr[:200]}")
        pytest.skip(f"semgrep not installable via uvx: {probe.stderr[:200]}")
    return cmd


def _run_semgrep(cmd: list[str], config: Path, target: Path, cwd: Path | None = None) -> dict[str, Any]:
    """Run semgrep and return the parsed JSON output. Exit codes 0 (no findings) and 1 (findings) are OK.

    The config path is passed as an absolute path because the rule's ``paths.include`` is
    relative to the scan root, and when ``cwd`` is a temp dir (rule 2 tests) a relative
    config path would not resolve.
    """
    result = subprocess.run(
        cmd + ["--config", str(config.resolve()), "--json", "--quiet", "-j", "1", str(target)],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(cwd) if cwd else None,
        check=False,
    )
    if result.returncode not in (0, 1):
        pytest.fail(f"semgrep exited {result.returncode} on {config.name} / {target}:\n{result.stderr[:500]}")
    return json.loads(result.stdout)


def _count(results: dict[str, Any]) -> int:
    return len(results.get("results", []))


# --- rule 2: rex-api-no-untrusted-parsing (path-filtered to services/api/**) ----------------------


def test_rule2_positive(semgrep: list[str], tmp_path: Path) -> None:
    """The positive fixture (subprocess + pickle in services/api) MUST trigger the rule."""
    rule = RULES_DIR / "rex-api-no-untrusted-parsing.yml"
    fixture = FIXTURES_DIR / "rex-api-no-untrusted-parsing" / "positive" / "sample.py"
    # The rule's paths.include is services/api/**, so the fixture must live at that relative path.
    work = tmp_path / "services" / "api"
    work.mkdir(parents=True)
    (work / "sample.py").write_text(fixture.read_text(encoding="utf-8"), encoding="utf-8")
    output = _run_semgrep(semgrep, rule, work / "sample.py", cwd=tmp_path)
    assert _count(output) >= 1, "positive fixture must trigger rex-api-no-untrusted-parsing"


def test_rule2_negative(semgrep: list[str], tmp_path: Path) -> None:
    """The negative fixture (json.loads only) MUST NOT trigger the rule."""
    rule = RULES_DIR / "rex-api-no-untrusted-parsing.yml"
    fixture = FIXTURES_DIR / "rex-api-no-untrusted-parsing" / "negative" / "sample.py"
    work = tmp_path / "services" / "api"
    work.mkdir(parents=True)
    (work / "sample.py").write_text(fixture.read_text(encoding="utf-8"), encoding="utf-8")
    output = _run_semgrep(semgrep, rule, work / "sample.py", cwd=tmp_path)
    assert _count(output) == 0, "negative fixture must not trigger rex-api-no-untrusted-parsing"


# --- rule 11: rex-no-custom-crypto (no path filter) ------------------------------------------------


def test_rule11_positive(semgrep: list[str]) -> None:
    """The positive fixture (MD5 + SHA-1 + hazmat import) MUST trigger the rule."""
    rule = RULES_DIR / "rex-no-custom-crypto.yml"
    fixture = FIXTURES_DIR / "rex-no-custom-crypto" / "positive" / "sample.py"
    output = _run_semgrep(semgrep, rule, fixture)
    assert _count(output) >= 1, "positive fixture must trigger rex-no-custom-crypto"


def test_rule11_negative(semgrep: list[str]) -> None:
    """The negative fixture (SHA-256 + Fernet only) MUST NOT trigger the rule."""
    rule = RULES_DIR / "rex-no-custom-crypto.yml"
    fixture = FIXTURES_DIR / "rex-no-custom-crypto" / "negative" / "sample.py"
    output = _run_semgrep(semgrep, rule, fixture)
    assert _count(output) == 0, "negative fixture must not trigger rex-no-custom-crypto"


# --- rule 9: rex-no-secrets-in-logs (no path filter) -----------------------------------------------


def test_rule9_positive(semgrep: list[str]) -> None:
    """The positive fixture (logging.info with api_key/password/token) MUST trigger the rule."""
    rule = RULES_DIR / "rex-no-secrets-in-logs.yml"
    fixture = FIXTURES_DIR / "rex-no-secrets-in-logs" / "positive" / "sample.py"
    output = _run_semgrep(semgrep, rule, fixture)
    assert _count(output) >= 1, "positive fixture must trigger rex-no-secrets-in-logs"


def test_rule9_negative(semgrep: list[str]) -> None:
    """The negative fixture (logging with user/count/request_id) MUST NOT trigger the rule."""
    rule = RULES_DIR / "rex-no-secrets-in-logs.yml"
    fixture = FIXTURES_DIR / "rex-no-secrets-in-logs" / "negative" / "sample.py"
    output = _run_semgrep(semgrep, rule, fixture)
    assert _count(output) == 0, "negative fixture must not trigger rex-no-secrets-in-logs"
