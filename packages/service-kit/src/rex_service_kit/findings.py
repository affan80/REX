"""Findings model linked to evidence (issue #79, hard rules 8, 10, 11).

A finding is a security-relevant observation about an artifact, linked to signed evidence.
AI output is advisory; a finding must link to signed evidence (rule 8).

Findings are:
- Linked to evidence (issue #57): every finding has an evidence_id
- Project-scoped (rule 10): RLS on the findings table
- Severity-classified (ADR-0011): critical/high/medium/low/informational
- Untrusted by default: a finding from a tool is a suggestion until reviewed
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID


class Severity(StrEnum):
    """REX five-level severity enum (ADR-0011)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class FindingStatus(StrEnum):
    """The lifecycle status of a finding."""

    DRAFT = "draft"  # tool output, not yet reviewed
    CONFIRMED = "confirmed"  # analyst confirmed, evidence linked
    DISMISSED = "dismissed"  # analyst dismissed (false positive)
    REPORTED = "reported"  # included in a report


@dataclass(frozen=True)
class Finding:
    """A security finding linked to signed evidence (issue #79).

    A finding without evidence is a draft (rule 8: AI is never proof).
    A confirmed finding must link to an evidence record (issue #57).
    """

    finding_id: UUID
    project_id: UUID
    artifact_sha256: str
    title: str
    description: str
    severity: Severity
    status: FindingStatus
    evidence_id: UUID | None = None  # None for drafts; required for confirmed
    tool_name: str | None = None  # which tool produced this finding
    ai_suggestion: bool = False  # True if AI suggested this (rule 8: advisory)


# SQL for the findings table (migration)
FINDINGS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS api.findings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id UUID NOT NULL UNIQUE,
    project_id UUID NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'confirmed', 'dismissed', 'reported')),
    evidence_id UUID REFERENCES api.evidence(evidence_id),
    tool_name TEXT,
    ai_suggestion BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE api.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.findings FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scope ON api.findings
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);

CREATE INDEX IF NOT EXISTS findings_project_idx ON api.findings (project_id, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS findings_evidence_idx ON api.findings (evidence_id);
"""


def validate_finding(finding: Finding) -> list[str]:
    """Validate a finding. Returns a list of error messages (empty if valid).

    Rule 8: a confirmed finding must have evidence.
    """
    errors: list[str] = []
    if finding.status == FindingStatus.CONFIRMED and finding.evidence_id is None:
        errors.append("a confirmed finding must link to evidence (rule 8)")
    if not finding.title:
        errors.append("title must not be empty")
    if not finding.description:
        errors.append("description must not be empty")
    return errors


__all__ = [
    "FINDINGS_TABLE_SQL",
    "Finding",
    "FindingStatus",
    "Severity",
    "validate_finding",
]
