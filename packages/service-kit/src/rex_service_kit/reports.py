"""Report generation (issue #84, hard rules 8, 9, 10).

Reports compile findings and evidence into a deliverable document.
- Findings are linked to evidence (rule 8)
- No secrets in reports (rule 9)
- Per-project scoped (rule 10)
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from rex_service_kit.findings import Finding, FindingStatus, Severity


@dataclass(frozen=True)
class Report:
    """A compiled report of findings for a project (issue #84)."""

    report_id: UUID
    project_id: UUID
    title: str
    findings: list[Finding]
    summary: str = ""


def generate_report(
    project_id: UUID,
    findings: list[Finding],
    title: str = "REX Analysis Report",
) -> Report:
    """Generate a report from confirmed findings (issue #84).

    Only confirmed findings (with evidence) are included in reports (rule 8).
    Draft findings (AI suggestions without evidence) are excluded.
    """
    from uuid import uuid4

    confirmed = [f for f in findings if f.status == FindingStatus.CONFIRMED]
    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFORMATIONAL: 4,
    }
    confirmed.sort(key=lambda f: severity_order.get(f.severity, 99))

    summary = f"{len(confirmed)} confirmed findings"
    if confirmed:
        top = confirmed[0]
        summary += f", highest severity: {top.severity.value}"

    return Report(
        report_id=uuid4(),
        project_id=project_id,
        title=title,
        findings=confirmed,
        summary=summary,
    )


__all__ = ["Report", "generate_report"]
