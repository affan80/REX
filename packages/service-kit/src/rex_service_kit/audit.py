"""Append-only audit log for sensitive operations (issue #58, hard rules 3, 8, 9).

Every sensitive operation writes an audit record: authorization decisions, artifact
ingestion, execution-permit issuance, and gateway decisions. The audit table is
append-only: a PostgreSQL trigger rejects ``UPDATE`` and ``DELETE`` on it.

The audit record is written in the same transaction as the operation it records, so a
failure to write the audit record rolls back the operation (ADR-0009 condition 5: "a
request whose record cannot be written is refused").

Hard rules:
  - 3 (deny by default): an unaudited sensitive operation is refused
  - 8 (AI is never proof): audit records are evidence, not AI output
  - 9 (no secrets): audit records never contain secret values; the redaction pipeline
    applies before any field is written
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection


async def write_audit(
    connection: AsyncConnection,
    *,
    actor: str,
    action: str,
    project_id: UUID | None,
    result: str,
    detail: dict[str, Any] | None = None,
    correlation_id: UUID | None = None,
    target: str | None = None,
) -> None:
    """Write one append-only audit record in the current transaction.

    The record is written to the ``api.audit_log`` table. A trigger rejects UPDATE and
    DELETE on the table, making it append-only. If the insert fails, the transaction is
    rolled back and the operation is refused (ADR-0009 condition 5).

    Args:
        connection: the transaction's database connection
        actor: who performed the action (user id, service id, or "system")
        action: what was done (e.g. "authz.decide", "ingest.artifact", "permit.issue", "gateway.egress")
        project_id: the project the action affects (None for system-level actions)
        result: "allow" or "deny" for authz; "success" or "failure" for other actions
        detail: additional structured detail (never secrets; redaction is the caller's job)
        correlation_id: the request's correlation id, if any
        target: what the action acted on (artifact id, membership subject, invitation
            id, permit jti), when the action names a concrete object (issue #344)
    """
    await connection.execute(
        text(
            "INSERT INTO api.audit_log "
            "(actor, action, project_id, result, detail, correlation_id, target) "
            "VALUES (:actor, :action, :project_id, :result, :detail, :correlation_id, :target)"
        ),
        {
            "actor": actor,
            "action": action,
            "project_id": str(project_id) if project_id else None,
            "result": result,
            "detail": _dump_detail(detail),
            "correlation_id": str(correlation_id) if correlation_id else None,
            "target": target,
        },
    )


def _dump_detail(detail: dict[str, Any] | None) -> str | None:
    """Serialise the detail dict to JSON, or None if empty."""
    if not detail:
        return None
    import json

    return json.dumps(detail, default=str, ensure_ascii=False)


# Audit action constants (the ``action`` column values)
AUTHZ_DECIDE = "authz.decide"
INGEST_ARTIFACT = "ingest.artifact"
PERMIT_ISSUE = "permit.issue"
GATEWAY_EGRESS = "gateway.egress"


__all__ = [
    "AUTHZ_DECIDE",
    "GATEWAY_EGRESS",
    "INGEST_ARTIFACT",
    "PERMIT_ISSUE",
    "write_audit",
]
