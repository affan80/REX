"""The project directory: CRUD and lifecycle for the project entity itself (issue #345).

Every project-scoped route so far (notes, artifacts, evidence) authorized a project id
from the URL against the ``ProjectAuthorizer`` — but no project entity existed. This
module adds the authoritative registry: create, list (cursor-paginated), read, update
and archive, under the same deny-by-default authorizer and the same per-request
row-level-security scope (``rex.project_id`` / ``rex.projects_visible``) as every other
resource: the database policy, not this code, is what keeps projects apart.

Lifecycle is archive-only. Archiving flips the row to ``archived`` and the project
becomes read-only everywhere: further project updates and archives are refused with 409,
and the notes write path and the artifact upload path refuse writes into an archived
project (``ensure_not_archived``). There is no restore endpoint and no DELETE grant —
an explicit restore policy (#343/#392 governance) would have to introduce both on purpose.
"""

# NOTE: no `from __future__ import annotations` here — the closure-local `Scoped`
# annotated dependency below must stay a runtime object for FastAPI to resolve it
# (module-level string annotations would leave it an unresolvable ForwardRef).

from collections.abc import AsyncIterator, Callable
from datetime import datetime
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from rex_service_kit import ApiException, error_responses, project_scope
from rex_service_kit.errors import request_id_of
from rex_service_kit.pagination import DEFAULT_LIMIT, CursorQuery, LimitQuery, decode_cursor, page_of
from sqlalchemy import Column, DateTime, MetaData, Table, Text, and_, func, insert, select, text, tuple_, update
from sqlalchemy import Uuid as SaUuid
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from rex_api.auditing import AuditSink, DatabaseAuditSink
from rex_api.authorization import ProjectLifecycleAuthorizer

memberships = Table(
    "memberships",
    MetaData(schema="api"),
    Column("project_id", SaUuid, primary_key=True),
    Column("subject", Text, primary_key=True),
    Column("role", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

projects = Table(
    "projects",
    MetaData(schema="api"),
    Column("id", SaUuid, primary_key=True, server_default=text("gen_random_uuid()")),
    Column("name", Text, nullable=False),
    Column("description", Text, nullable=False, server_default=text("''")),
    Column("state", Text, nullable=False, server_default=text("'active'")),
    Column("owner_subject", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


class ProjectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200, description="The human-readable project name.")
    description: str = Field(default="", max_length=2000, description="What this project investigates.")


class ProjectUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)


class Project(BaseModel):
    id: UUID
    name: str
    description: str
    state: str
    owner_subject: str
    created_at: datetime
    updated_at: datetime


class ProjectPage(BaseModel):
    items: list[Project]
    next_cursor: str | None = Field(description="Pass as `cursor` to get the next page; null on the last page.")


async def ensure_not_archived(connection: AsyncConnection, project_id: UUID) -> None:
    """Refuse writes into an archived project (issue #345, criterion 3).

    Runs inside the caller's project-scoped transaction: the row is visible through
    ``rex.project_id``; an absent row means the project entity does not exist (the
    resource routes keep working for URL-scoped projects created before #345).
    """
    row = (await connection.execute(select(projects.c.state).where(projects.c.id == project_id))).one_or_none()
    if row is not None and row.state == "archived":
        raise ApiException(409, "project_archived", "This project is archived and read-only.")


def projects_router(
    engine: AsyncEngine,
    authorizer: ProjectLifecycleAuthorizer,
    audit_sink: AuditSink | None = None,
) -> APIRouter:
    audit: AuditSink = audit_sink or DatabaseAuditSink(engine)
    router = APIRouter(prefix="/v1/projects", tags=["projects"])

    def require(action: str) -> Callable[[Request, UUID], AsyncIterator[AsyncConnection]]:
        """Authorize one policy operation, then open the RLS scope (issue #343:
        the action is the policy table's operation name, not the HTTP method).
        The decision's allow record (issue #342) is written inside that transaction
        — commit/rollback together with the operation; the fail-fast deny happens
        before any database round trip."""

        async def dep(request: Request, project_id: UUID) -> AsyncIterator[AsyncConnection]:
            granted = await authorizer.authorize(request, project_id, action, defer_record=True)
            async with engine.begin() as connection, project_scope(connection, project_id):
                if granted is not None:
                    await granted.record_on(connection)
                yield connection

        return dep

    @router.post("", status_code=201, response_model=Project, name="create_project", summary="Create a project")
    async def create_project(request: Request, body: ProjectIn) -> Project:
        project_id = uuid4()
        subject = await authorizer.authorize_create(request, project_id)
        async with engine.begin() as connection, project_scope(connection, project_id):
            result = await connection.execute(
                insert(projects)
                .values(
                    id=project_id, name=body.name, description=body.description, state="active", owner_subject=subject
                )
                .returning(*projects.c)
            )
            # Issue #343: the creator becomes the project's first owner — the
            # membership table is the single source of the role gate.
            await connection.execute(insert(memberships).values(project_id=project_id, subject=subject, role="owner"))
            # Commit before the response bytes are sent: a client that writes and reads
            # again immediately must never observe the pre-commit snapshot (see notes).
            await connection.commit()
        return Project.model_validate(result.one()._asdict())

    @router.get(
        "",
        response_model=ProjectPage,
        responses=error_responses(400),
        name="list_projects",
        summary="List the projects this identity can access, oldest first",
    )
    async def list_projects(
        request: Request,
        limit: LimitQuery = DEFAULT_LIMIT,
        cursor: CursorQuery = None,
    ) -> ProjectPage:
        accessible = await authorizer.accessible_projects(request)
        query = select(*projects.c)
        if cursor is not None:
            try:
                created, project_id = decode_cursor(cursor)
                after = (datetime.fromisoformat(str(created)), UUID(str(project_id)))
            except ValueError, TypeError:
                raise ApiException(400, "invalid_cursor", "The cursor is not valid.") from None
            query = query.where(and_(tuple_(projects.c.created_at, projects.c.id) > tuple_(*after)))
        # The visibility set is an authorizer decision, injected into the RLS policy
        # server-side; the database returns nothing the caller was not authorized for.
        visible = ",".join(sorted({str(p) for p in accessible}))
        async with engine.begin() as connection:
            await connection.execute(text("SELECT set_config('rex.projects_visible', :v, true)"), {"v": visible})
            rows = (
                await connection.execute(query.order_by(projects.c.created_at, projects.c.id).limit(limit + 1))
            ).all()
        page = page_of(rows, limit, key=lambda row: [row.created_at.isoformat(), str(row.id)])
        return ProjectPage(
            items=[Project.model_validate(row._asdict()) for row in page.items], next_cursor=page.next_cursor
        )

    @router.get(
        "/{project_id}",
        response_model=Project,
        responses=error_responses(404),
        name="read_project",
        summary="Read one project",
    )
    async def read_project(
        project_id: UUID, connection: Annotated[AsyncConnection, Depends(require("project.read"))]
    ) -> Project:
        row = (await connection.execute(select(*projects.c).where(projects.c.id == project_id))).one_or_none()
        if row is None:
            raise ApiException(404, "not_found", "No such project.")
        return Project.model_validate(row._asdict())

    @router.patch(
        "/{project_id}",
        response_model=Project,
        responses=error_responses(404, 409),
        name="update_project",
        summary="Update name/description (owner only)",
    )
    async def update_project(
        project_id: UUID,
        request: Request,
        body: ProjectUpdate,
        connection: Annotated[AsyncConnection, Depends(require("project.update"))],
    ) -> Project:
        row = (await connection.execute(select(*projects.c).where(projects.c.id == project_id))).one_or_none()
        if row is None:
            raise ApiException(404, "not_found", "No such project.")
        if row.owner_subject != await authorizer.subject(request):
            raise ApiException(403, "forbidden", "Only the project owner may change the project.")
        if row.state == "archived":
            raise ApiException(409, "project_archived", "This project is archived and read-only.")
        changes = {k: v for k, v in body.model_dump(exclude_none=True).items()}
        result = await connection.execute(
            update(projects)
            .where(projects.c.id == project_id)
            .values(**changes, updated_at=func.now())
            .returning(*projects.c)
        )
        await connection.commit()
        return Project.model_validate(result.one()._asdict())

    @router.post(
        "/{project_id}/archive",
        response_model=Project,
        responses=error_responses(404, 409),
        name="archive_project",
        summary="Archive a project (owner only): the project becomes read-only",
    )
    async def archive_project(
        project_id: UUID,
        request: Request,
        connection: Annotated[AsyncConnection, Depends(require("project.archive"))],
    ) -> Project:
        row = (await connection.execute(select(*projects.c).where(projects.c.id == project_id))).one_or_none()
        if row is None:
            raise ApiException(404, "not_found", "No such project.")
        if row.owner_subject != await authorizer.subject(request):
            raise ApiException(403, "forbidden", "Only the project owner may archive the project.")
        if row.state == "archived":
            raise ApiException(409, "project_archived", "This project is archived and read-only.")
        result = await connection.execute(
            update(projects)
            .where(projects.c.id == project_id)
            .values(state="archived", updated_at=func.now())
            .returning(*projects.c)
        )
        await connection.commit()
        await audit.write(
            project_id,
            "project.archive",
            "success",
            {"name": row.name},
            correlation_id=request_id_of(request.scope.get("state")),
        )
        return Project.model_validate(result.one()._asdict())

    return router
