"""Authorization wrapper that audits every decision (ADR-0009 condition 5, issue #46).

The API's authorization wrapper, not ``decide()``, writes one append-only audit record per
decision. It writes it to the audit log that #58 owns ("audit events for authz"). If the
record cannot be written, the request is refused (B1-5).

The wrapper:
1. Calls ``decide()`` with the subject, operation, project and attributes.
2. Writes an audit record (actor, operation, project, rule_id, result, policy_version).
3. Raises ``ApiException(403)`` if the decision is a deny.

The existing ``DenyAll`` in ``services/api/authorization.py`` is kept as the default when no
policy is configured (the API starts with deny-by-default, issue #29).
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncConnection

from rex_service_kit.audit import write_audit
from rex_service_kit.errors import ApiException
from rex_service_kit.policy import (
    Attributes,
    Decision,
    Operation,
    Project,
    Subject,
    decide,
)


async def authorize_and_audit(
    connection: AsyncConnection,
    subject: Subject,
    operation: Operation,
    project_id: UUID,
    project_archived: bool,
    attributes: Attributes | None = None,
    *,
    actor: str | None = None,
) -> Decision:
    """Authorize, audit, and raise on deny.

    Args:
        connection: the request's database transaction (for the audit record)
        subject: who is asking, with their per-project role
        operation: what they want to do
        project_id: the project being accessed
        project_archived: whether the project is archived (trusted attribute)
        attributes: trusted attributes (evidence_signed, target_authorized)
        actor: the actor id for the audit record (defaults to subject.id)

    Returns:
        The Decision (allowed=True) if authorized.

    Raises:
        ApiException(403): if the decision is a deny.
        Exception: if the audit record cannot be written (the request is refused, B1-5).
    """
    project = Project(id=project_id, archived=project_archived)
    decision = decide(subject, operation, project, attributes)

    # Condition 5: write the audit record in the same transaction
    await write_audit(
        connection,
        actor=actor or subject.id,
        action=f"authz.{operation.value}",
        project_id=project_id,
        result="allow" if decision.allowed else "deny",
        detail={
            "rule_id": decision.rule_id,
            "reason": decision.reason.value,
            "policy_version": decision.policy_version,
        },
    )

    if not decision.allowed:
        raise ApiException(403, "forbidden", "You are not allowed to do that.")

    return decision


__all__ = ["authorize_and_audit"]
