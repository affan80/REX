"""Regression tests for repository governance (issue #32, hard rules 9, 11, 14).

Verifies the governance files that enforce REX's security posture exist and have the
required content. This is the regression test required for the `security` label: if a
governance file is removed or weakened, this test fails.

What is checked:

  GOV-SECURITY   SECURITY.md exists, has private reporting instructions, and does not
                 ask for real malware or secrets
  GOV-CODEOWNERS CODEOWNERS exists and covers the security-sensitive paths (auth, crypto,
                 sandbox, network-gateway, validation, workflows, CODEOWNERS itself)
  GOV-PR-TEMPLATE  the PR template has sections for plan, tests, docs/ADRs, risks
  GOV-ISSUE-FORMS  issue templates exist for bug, feature, ADR, and security reports
  GOV-PR-TITLE   the PR title validator exists (scripts/check_pr_title.py) and is wired
                 into ci.yml
  GOV-SCORECARD  the OpenSSF Scorecard workflow exists and is pinned to a SHA
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
SECURITY_MD = REPO / "SECURITY.md"
CODEOWNERS = REPO / ".github" / "CODEOWNERS"
PR_TEMPLATE = REPO / ".github" / "pull_request_template.md"
ISSUE_TEMPLATES_DIR = REPO / ".github" / "ISSUE_TEMPLATE"
SCORECARD_WORKFLOW = REPO / ".github" / "workflows" / "scorecard.yml"
CI_WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"
PR_TITLE_SCRIPT = REPO / "scripts" / "check_pr_title.py"

REQUIRED_CODEOWNER_PATHS = [
    "auth",
    "crypto",
    "sandbox",
    "network-gateway",
    "validation",
    ".github/workflows/",
    ".github/CODEOWNERS",
    "SECURITY.md",
]

REQUIRED_PR_TEMPLATE_SECTIONS = ["Summary", "Plan", "Tests", "Documentation and ADRs", "Risks"]

REQUIRED_ISSUE_TEMPLATES = ["bug_report.yml", "feature_request.yml", "adr.yml", "security.yml"]


def test_security_md_exists_and_has_private_reporting() -> None:
    assert SECURITY_MD.is_file(), "SECURITY.md must exist"
    text = SECURITY_MD.read_text(encoding="utf-8")
    assert "Private Vulnerability Reporting" in text or "private vulnerability" in text.lower(), (
        "SECURITY.md must mention private vulnerability reporting"
    )
    assert "Do not open a public GitHub issue" in text, (
        "SECURITY.md must say not to open a public issue for vulnerabilities"
    )


def test_security_md_does_not_request_malware_or_secrets() -> None:
    text = SECURITY_MD.read_text(encoding="utf-8")
    assert "no real malware" in text.lower() or "no real malware" in text, (
        "SECURITY.md must say not to include real malware"
    )
    assert "no secrets" in text.lower() or "no secrets" in text, "SECURITY.md must say not to include secrets"


def test_security_md_lists_supported_versions() -> None:
    text = SECURITY_MD.read_text(encoding="utf-8")
    assert "Supported versions" in text, "SECURITY.md must have a supported versions section"
    assert "main" in text and "dev" in text, "SECURITY.md must mention main and dev branches"


def test_codeowners_covers_sensitive_paths() -> None:
    assert CODEOWNERS.is_file(), ".github/CODEOWNERS must exist"
    text = CODEOWNERS.read_text(encoding="utf-8")
    for path in REQUIRED_CODEOWNER_PATHS:
        assert path in text, f"CODEOWNERS must cover sensitive path: {path}"


def test_pr_template_has_required_sections() -> None:
    assert PR_TEMPLATE.is_file(), ".github/pull_request_template.md must exist"
    text = PR_TEMPLATE.read_text(encoding="utf-8")
    for section in REQUIRED_PR_TEMPLATE_SECTIONS:
        assert section in text, f"PR template must have a '{section}' section"


def test_issue_templates_exist() -> None:
    assert ISSUE_TEMPLATES_DIR.is_dir(), ".github/ISSUE_TEMPLATE/ must exist"
    for template in REQUIRED_ISSUE_TEMPLATES:
        assert (ISSUE_TEMPLATES_DIR / template).is_file(), f"Issue template {template} must exist"


def test_security_issue_template_has_safe_disclosure_guidance() -> None:
    text = (ISSUE_TEMPLATES_DIR / "security.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    body = str(data.get("body", []))
    assert "private" in body.lower() or "security advisory" in body.lower(), (
        "security issue template must guide users to private reporting"
    )


def test_pr_title_check_script_exists() -> None:
    assert PR_TITLE_SCRIPT.is_file(), "scripts/check_pr_title.py must exist"


def test_pr_title_check_is_wired_into_ci() -> None:
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "pr-title" in text, "ci.yml must have a pr-title job"
    assert "check_pr_title.py" in text, "ci.yml must run scripts/check_pr_title.py"


def test_scorecard_workflow_exists_and_is_pinned() -> None:
    assert SCORECARD_WORKFLOW.is_file(), ".github/workflows/scorecard.yml must exist"
    text = SCORECARD_WORKFLOW.read_text(encoding="utf-8")
    # Every uses: must be pinned to a full SHA
    uses = re.findall(r"uses:\s+(\S+)", text)
    for ref in uses:
        if ref.startswith("docker://"):
            continue
        assert re.match(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", ref), (
            f"scorecard.yml action {ref} must be pinned to a full commit SHA"
        )


def test_scorecard_workflow_has_no_default_permissions() -> None:
    text = SCORECARD_WORKFLOW.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    assert data.get("permissions") == {}, "scorecard.yml must set top-level permissions: {}"
