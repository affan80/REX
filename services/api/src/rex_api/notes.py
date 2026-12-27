"""Notes: the project-scoped example resource. Every statement runs inside `project_scope`, so row-level security,
not this code, is what keeps projects apart; the explicit `project_id` filters are defence in depth."""

from collections.abc import AsyncIterator, Callable
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from rex_service_kit import ApiException, error_responses, project_scope
from rex_service_kit.pagination import DEFAULT_LIMIT, CursorQuery, LimitQuery, decode_cursor, page_of
from sqlalchemy import Column, DateTime, MetaData, Table, Text, and_, func, insert, select, text, tuple_
from sqlalchemy import Uuid as SaUuid
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from rex_api.authorization import ProjectAuthorizer
from rex_api.projects import ensure_not_archived

notes = Table(
    "notes",
    MetaData(schema="api"),
    Column("id", SaUuid, primary_key=True, server_default=text("gen_random_uuid()")),
    Column("project_id", SaUuid, nullable=False),
    Column("body", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=1, max_length=2000, description="The note text.")


class Note(BaseModel):
    id: UUID
    project_id: UUID
    body: str
    created_at: datetime


class NotePage(BaseModel):
    items: list[Note]
    next_cursor: str | None = Field(description="Pass as `cursor` to get the next page; null on the last page.")


def notes_router(engine: AsyncEngine, authorizer: ProjectAuthorizer) -> APIRouter:
    router = APIRouter(prefix="/v1/projects/{project_id}/notes", tags=["notes"])

    def require(action: str) -> Callable[[Request, UUID], AsyncIterator[AsyncConnection]]:
        """Authorize one policy operation, then hand the scoped transaction to the
        route (issue #343: the action is the policy table's operation name, not the
        HTTP method). The decision's allow record (issue #342) is written inside
        that transaction, so the operation and its decision commit or roll back
        together; the fail-fast deny happens before any database round trip."""

        async def dep(request: Request, project_id: UUID) -> AsyncIterator[AsyncConnection]:
            # NOTE: FastAPI (0.106+) runs the exit code of yield dependencies — the
            # `engine.begin()` commit below — AFTER the response bytes are sent. A
            # write handler therefore commits explicitly (see `create`) so a 2xx
            # response implies the write is committed: a client that writes and
            # reads again immediately must never observe the pre-commit snapshot.
            granted = await authorizer.authorize(request, project_id, action, defer_record=True)
            async with engine.begin() as connection, project_scope(connection, project_id):
                if granted is not None:
                    await granted.record_on(connection)
                yield connection

        return dep

    @router.post(
        "",
        status_code=201,
        response_model=Note,
        responses=error_responses(409),
        name="create",
        summary="Create a note",
    )
    async def create(
        project_id: UUID, body: NoteIn, connection: Annotated[AsyncConnection, Depends(require("notes.create"))]
    ) -> Note:
        # Issue #345: an archived project is read-only — the write is refused here,
        # in the same scoped transaction the insert would have used. The 409 is part of
        # the published contract (issue #418): a client must be able to build on it.
        await ensure_not_archived(connection, project_id)
        result = await connection.execute(
            insert(notes).values(project_id=project_id, body=body.body).returning(*notes.c)
        )
        await connection.commit()
        return Note.model_validate(result.one()._asdict())

    @router.get(
        "", response_model=NotePage, responses=error_responses(400), name="list", summary="List notes, oldest first"
    )
    async def list_notes(
        project_id: UUID,
        connection: Annotated[AsyncConnection, Depends(require("notes.list"))],
        limit: LimitQuery = DEFAULT_LIMIT,
        cursor: CursorQuery = None,
    ) -> NotePage:
        size = limit
        query = select(*notes.c).where(notes.c.project_id == project_id)
        if cursor is not None:
            try:
                created, note_id = decode_cursor(cursor)
                after = (datetime.fromisoformat(str(created)), UUID(str(note_id)))
            except ValueError, TypeError:
                raise ApiException(400, "invalid_cursor", "The cursor is not valid.") from None
            query = query.where(and_(tuple_(notes.c.created_at, notes.c.id) > tuple_(*after)))
        rows = (await connection.execute(query.order_by(notes.c.created_at, notes.c.id).limit(size + 1))).all()
        page = page_of(rows, size, key=lambda row: [row.created_at.isoformat(), str(row.id)])
        return NotePage(items=[Note.model_validate(row._asdict()) for row in page.items], next_cursor=page.next_cursor)

    @router.get("/{note_id}", response_model=Note, responses=error_responses(404), name="read", summary="Read one note")
    async def read(
        project_id: UUID,
        note_id: UUID,
        connection: Annotated[AsyncConnection, Depends(require("notes.read"))],
    ) -> Note:
        row = (
            await connection.execute(select(*notes.c).where(notes.c.project_id == project_id, notes.c.id == note_id))
        ).one_or_none()
        if row is None:
            raise ApiException(404, "not_found", "No such note.")
        return Note.model_validate(row._asdict())

    return router
