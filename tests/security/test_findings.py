"""Regression tests for findings model (issue #79, rules 8, 10, 11)."""

from __future__ import annotations

from uuid import UUID, uuid4

from rex_service_kit.findings import (
    FINDINGS_TABLE_SQL,
    Finding,
    FindingStatus,
    Severity,
    validate_finding,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")


def test_severity_has_five_levels() -> None:
    assert len(Severity) == 5
    assert Severity.CRITICAL == "critical"
    assert Severity.INFORMATIONAL == "informational"


def test_confirmed_finding_requires_evidence() -> None:
    """A confirmed finding must link to evidence (rule 8)."""
    finding = Finding(
        finding_id=uuid4(),
        project_id=PROJECT_A,
        artifact_sha256="abc",
        title="test",
        description="desc",
        severity=Severity.HIGH,
        status=FindingStatus.CONFIRMED,
        evidence_id=None,
    )
    errors = validate_finding(finding)
    assert any("evidence" in e for e in errors)


def test_draft_finding_does_not_require_evidence() -> None:
    """A draft finding does not require evidence (rule 8: AI is advisory)."""
    finding = Finding(
        finding_id=uuid4(),
        project_id=PROJECT_A,
        artifact_sha256="abc",
        title="test",
        description="desc",
        severity=Severity.LOW,
        status=FindingStatus.DRAFT,
    )
    assert validate_finding(finding) == []


def test_findings_table_has_rls() -> None:
    assert "ENABLE ROW LEVEL SECURITY" in FINDINGS_TABLE_SQL
    assert "FORCE ROW LEVEL SECURITY" in FINDINGS_TABLE_SQL


def test_findings_table_references_evidence() -> None:
    assert "evidence_id" in FINDINGS_TABLE_SQL
    assert "api.evidence" in FINDINGS_TABLE_SQL


def test_finding_is_project_scoped() -> None:
    finding = Finding(
        finding_id=uuid4(),
        project_id=PROJECT_A,
        artifact_sha256="abc",
        title="test",
        description="desc",
        severity=Severity.MEDIUM,
        status=FindingStatus.DRAFT,
    )
    assert finding.project_id == PROJECT_A


def test_ai_suggestion_is_advisory() -> None:
    """AI-suggested findings are marked as advisory (rule 8)."""
    finding = Finding(
        finding_id=uuid4(),
        project_id=PROJECT_A,
        artifact_sha256="abc",
        title="AI suggested",
        description="desc",
        severity=Severity.LOW,
        status=FindingStatus.DRAFT,
        ai_suggestion=True,
    )
    assert finding.ai_suggestion is True
