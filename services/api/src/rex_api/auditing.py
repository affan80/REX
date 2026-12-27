"""The routes' audit sink (issue #270), shared by the artifacts and projects routes.

The default sink is the API's own database (append-only ``api.audit_log`` under FORCE
RLS, migration 0008). Tests may inject an in-memory sink to stay DB-free while still
asserting that every authorized action left a trail.
"""

from __future__ import annotations

from typing import Protocol
from uuid import UUID

from rex_service_kit.audit import write_audit
from rex_service_kit.db import project_scope
from sqlalchemy.ext.asyncio import AsyncEngine

AUDIT_ACTOR = "rex-api"  # the OIDC identity (#3) is not wired yet; the service is the actor


class AuditSink(Protocol):
    """Where the routes' audit records go (issue #270, enriched by issue #344)."""

    async def write(
        self,
        project_id: UUID,
        action: str,
        result: str,
        detail: dict,
        *,
        target: str | None = None,
        correlation_id: UUID | None = None,
    ) -> None: ...


class DatabaseAuditSink:
    """Writes audit records to ``api.audit_log`` in the project's row-level scope.

    ADR-0009 condition 5 / B1-5: a request whose audit record cannot be written is
    refused — a failure here propagates and the route never completes unaudited.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def write(
        self,
        project_id: UUID,
        action: str,
        result: str,
        detail: dict,
        *,
        target: str | None = None,
        correlation_id: UUID | None = None,
    ) -> None:
        async with self._engine.begin() as connection:
            async with project_scope(connection, project_id):
                await write_audit(
                    connection,
                    actor=AUDIT_ACTOR,
                    action=action,
                    project_id=project_id,
                    result=result,
                    detail=detail,
                    target=target,
                    correlation_id=correlation_id,
                )
