"""Structural regression test for the SAST workflow (issue #25, hard rules 2, 9, 11).

Verifies that the SAST workflow, the CodeQL config, the three custom Semgrep rules, and
their positive/negative fixtures all exist and are well-formed. This test does not run
Semgrep itself (that is ``test_semgrep_rules.py``); it catches structural drift — a missing
rule file, a missing fixture, a workflow that lost a job — before CI runs the real scan.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github" / "workflows" / "sast.yml"
CODEQL_CONFIG = REPO / ".github" / "codeql" / "codeql-config.yml"
RULES_DIR = REPO / ".semgrep" / "rules"
FIXTURES_DIR = REPO / "tests" / "security" / "semgrep" / "fixtures"

EXPECTED_RULES = {
    "rex-api-no-untrusted-parsing",
    "rex-no-custom-crypto",
    "rex-no-secrets-in-logs",
}

RULE_ID_RE = re.compile(r"^\s*-\s*id:\s*(\S+)")


def test_sast_workflow_exists() -> None:
    assert WORKFLOW.is_file(), "SAST workflow .github/workflows/sast.yml must exist"


def test_sast_workflow_jobs() -> None:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    jobs = data.get("jobs", {})
    assert "codeql" in jobs, "sast.yml must have a codeql job"
    assert "semgrep" in jobs, "sast.yml must have a semgrep job"
    # CodeQL must scan Python and JS/TS with security-extended.
    init_step = next(s for s in jobs["codeql"]["steps"] if "codeql-action/init" in s.get("uses", ""))
    with_args = init_step.get("with", {})
    assert "python" in with_args.get("languages", ""), "CodeQL must scan Python"
    assert "javascript-typescript" in with_args.get("languages", ""), "CodeQL must scan JS/TS"
    assert with_args.get("queries") == "security-extended", "CodeQL must use security-extended suite"
    # Semgrep must produce SARIF and upload it to code scanning.
    run_step = next(s for s in jobs["semgrep"]["steps"] if "--sarif" in s.get("run", ""))
    assert run_step, "Semgrep job must have a step that outputs SARIF"
    assert "--config .semgrep/rules/" in run_step["run"], "Semgrep must use custom rules"
    upload_step = next(
        (s for s in jobs["semgrep"]["steps"] if "codeql-action/upload-sarif" in s.get("uses", "")),
        None,
    )
    assert upload_step, "Semgrep job must upload SARIF to GitHub code scanning"


def test_sast_workflow_permissions() -> None:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert data.get("permissions") == {}, "sast.yml must set top-level permissions: {}"
    for job_name, job in data.get("jobs", {}).items():
        perms = job.get("permissions", {})
        assert "contents" in perms and perms["contents"] == "read", f"{job_name} needs contents: read"
        assert perms.get("security-events") == "write", f"{job_name} needs security-events: write"


def test_codeql_config_exists() -> None:
    assert CODEQL_CONFIG.is_file(), "CodeQL config .github/codeql/codeql-config.yml must exist"
    data = yaml.safe_load(CODEQL_CONFIG.read_text(encoding="utf-8"))
    assert "paths" in data, "CodeQL config must list scan paths"
    assert "services" in data["paths"], "CodeQL config must scan services/"
    assert "packages" in data["paths"], "CodeQL config must scan packages/"


def test_semgrep_rules_exist() -> None:
    rule_files = sorted(RULES_DIR.glob("*.yml"))
    assert rule_files, "No Semgrep rule files found in .semgrep/rules/"
    found_ids: set[str] = set()
    for rule_file in rule_files:
        for line in rule_file.read_text(encoding="utf-8").splitlines():
            m = RULE_ID_RE.match(line)
            if m:
                found_ids.add(m.group(1))
    missing = EXPECTED_RULES - found_ids
    assert not missing, f"Missing Semgrep rules: {missing}"


def test_fixtures_exist() -> None:
    for rule_id in EXPECTED_RULES:
        fixture_dir = FIXTURES_DIR / rule_id
        assert fixture_dir.is_dir(), f"Fixture dir missing for {rule_id}"
        positive = fixture_dir / "positive" / "sample.py"
        negative = fixture_dir / "negative" / "sample.py"
        assert positive.is_file() and positive.stat().st_size > 0, f"Positive fixture missing for {rule_id}"
        assert negative.is_file() and negative.stat().st_size > 0, f"Negative fixture missing for {rule_id}"
