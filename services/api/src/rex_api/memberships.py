"""Membership, roles and invitations (issue #343).

Roles are the policy engine's per-project vocabulary (ADR-0009): viewer, analyst,
owner. The `owner` role is reachable only through ownership transfer — the
single-owner invariant lives in `api.projects.owner_subject`, so direct member
management assigns viewer/analyst only. Every mutation is audited (rule 3/8):
the audit records who acted on whom.

Removed members lose access immediately: the engine-backed authorizer re-reads
the live membership row on every request (ADR-0009 condition 4 — per-project,
per-request, never cached), so a removed member's next call — including one
from an existing session — is refused.
"""

from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from rex_service_kit import ApiException, error_responses, project_scope
from rex_service_kit.errors import request_id_of
from rex_service_kit.pagination import DEFAULT_LIMIT, CursorQuery, LimitQuery, decode_cursor, page_of
from sqlalchemy import Column, DateTime, MetaData, Table, Text, and_, delete, func, insert, select, text, tuple_, update
from sqlalchemy import Uuid as SaUuid
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from rex_api.auditing import AuditSink, DatabaseAuditSink
from rex_api.authorization import ProjectLifecycleAuthorizer
from rex_api.projects import Project, ensure_not_archived, memberships, projects

INVITATION_TTL_DAYS = 7  # an invitation lives one week; revocation is explicit

invitations = Table(
    "invitations",
    MetaData(schema="api"),
    Column("invitation_id", SaUuid, primary_key=True, server_default=text("gen_random_uuid()")),
    Column("project_id", SaUuid, nullable=False),
    Column("subject", Text, nullable=False),
    Column("role", Text, nullable=False),
    Column("invited_by", Text, nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("accepted_at", DateTime(timezone=True), nullable=True),
    Column("revoked_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


class Member(BaseModel):
    project_id: UUID
    subject: str
    role: str
    created_at: datetime
    updated_at: datetime


class MemberPage(BaseModel):
    items: list[Member]
    next_cursor: str | None = Field(description="Pass as `cursor` to get the next page; null on the last page.")


class MemberIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The owner role is only reachable through ownership transfer (single-owner
    # invariant): permitted roles here are viewer and analyst.
    subject: str = Field(min_length=1, max_length=128, description="The subject being added.")
    role: Literal["viewer", "analyst"]


class RoleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["viewer", "analyst"]


class InvitationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=128, description="The invited subject.")
    role: Literal["viewer", "analyst"]


class Invitation(BaseModel):
    invitation_id: UUID
    project_id: UUID
    subject: str
    role: str
    invited_by: str
    expires_at: datetime
    accepted_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class TransferIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=128, description="The member becoming the owner.")


def memberships_router(
    engine: AsyncEngine,
    authorizer: ProjectLifecycleAuthorizer,
    audit_sink: AuditSink | None = None,
) -> APIRouter:
    audit: AuditSink = audit_sink or DatabaseAuditSink(engine)
    router = APIRouter(prefix="/v1/projects/{project_id}", tags=["memberships"])

    def require(action: str) -> Callable[[Request, UUID], AsyncIterator[AsyncConnection]]:
        async def dep(request: Request, project_id: UUID) -> AsyncIterator[AsyncConnection]:
            # Issue #342: fail-fast deny, then the decision's allow record inside
            # this transaction (commit/rollback together with the mutation).
            granted = await authorizer.authorize(request, project_id, action, defer_record=True)
            async with engine.begin() as connection, project_scope(connection, project_id):
                if granted is not None:
                    await granted.record_on(connection)
                yield connection

        return dep

    async def invited(request: Request, project_id: UUID) -> AsyncIterator[AsyncConnection]:
        """The invitation-acceptance scope: authentication only — the membership does
        not exist yet, so authorization is the identity binding checked in the route
        (the invitation's subject must be the caller's)."""
        await authorizer.subject(request)
        async with engine.begin() as connection, project_scope(connection, project_id):
            yield connection

    Member_ = Annotated[AsyncConnection, Depends(require("membership.read"))]  # noqa: N806
    OwnerMutate = Annotated[AsyncConnection, Depends(require("membership.add"))]  # noqa: N806
    OwnerRole = Annotated[AsyncConnection, Depends(require("membership.role"))]  # noqa: N806
    OwnerRemove = Annotated[AsyncConnection, Depends(require("membership.remove"))]  # noqa: N806
    OwnerInvite = Annotated[AsyncConnection, Depends(require("invitation.create"))]  # noqa: N806
    OwnerRevoke = Annotated[AsyncConnection, Depends(require("invitation.revoke"))]  # noqa: N806
    OwnerTransfer = Annotated[AsyncConnection, Depends(require("project.transfer"))]  # noqa: N806
    Invited = Annotated[AsyncConnection, Depends(invited)]  # noqa: N806

    @router.get(
        "/members",
        response_model=MemberPage,
        responses=error_responses(400),
        name="list_members",
        summary="List the project's members, oldest first",
    )
    async def list_members(
        project_id: UUID,
        connection: Member_,
        limit: LimitQuery = DEFAULT_LIMIT,
        cursor: CursorQuery = None,
    ) -> MemberPage:
        query = select(*memberships.c).where(memberships.c.project_id == project_id)
        if cursor is not None:
            try:
                created, subject = decode_cursor(cursor)
                after = (datetime.fromisoformat(str(created)), str(subject))
            except ValueError, TypeError:
                raise ApiException(400, "invalid_cursor", "The cursor is not valid.") from None
            query = query.where(and_(tuple_(memberships.c.created_at, memberships.c.subject) > tuple_(*after)))
        rows = (
            await connection.execute(query.order_by(memberships.c.created_at, memberships.c.subject).limit(limit + 1))
        ).all()
        page = page_of(rows, limit, key=lambda row: [row.created_at.isoformat(), str(row.subject)])
        return MemberPage(
            items=[Member.model_validate(row._asdict()) for row in page.items], next_cursor=page.next_cursor
        )

    @router.post(
        "/members",
        status_code=201,
        response_model=Member,
        responses=error_responses(409),
        name="add_member",
        summary="Add a member with a permitted role (owner only)",
    )
    async def add_member(project_id: UUID, request: Request, body: MemberIn, connection: OwnerMutate) -> Member:
        await ensure_not_archived(connection, project_id)
        existing = (
            await connection.execute(
                select(memberships.c.subject).where(
                    memberships.c.project_id == project_id, memberships.c.subject == body.subject
                )
            )
        ).one_or_none()
        if existing is not None:
            raise ApiException(409, "already_a_member", "This subject is already a member of the project.")
        row = await connection.execute(
            insert(memberships)
            .values(project_id=project_id, subject=body.subject, role=body.role)
            .returning(*memberships.c)
        )
        await connection.commit()
        member = Member.model_validate(row.one()._asdict())
        await audit.write(
            project_id,
            "membership.add",
            "success",
            {"subject": member.subject, "role": member.role},
            target=member.subject,
            correlation_id=request_id_of(request.scope.get("state")),
        )
        return member

    @router.patch(
        "/members/{subject}",
        response_model=Member,
        responses=error_responses(404, 409),
        name="change_member_role",
        summary="Change a member's role (owner only; the owner role itself moves only by transfer)",
    )
    async def change_member_role(
        project_id: UUID, request: Request, subject: str, body: RoleUpdate, connection: OwnerRole
    ) -> Member:
        await ensure_not_archived(connection, project_id)
        row = (
            await connection.execute(
                select(*memberships.c).where(memberships.c.project_id == project_id, memberships.c.subject == subject)
            )
        ).one_or_none()
        if row is None:
            raise ApiException(404, "not_found", "No such member.")
        if row.role == "owner":
            raise ApiException(409, "member_is_owner", "The owner's role moves only by ownership transfer.")
        result = await connection.execute(
            update(memberships)
            .where(memberships.c.project_id == project_id, memberships.c.subject == subject)
            .values(role=body.role, updated_at=func.now())
            .returning(*memberships.c)
        )
        await connection.commit()
        member = Member.model_validate(result.one()._asdict())
        await audit.write(
            project_id,
            "membership.role",
            "success",
            {"subject": member.subject, "role": member.role},
            target=member.subject,
            correlation_id=request_id_of(request.scope.get("state")),
        )
        return member

    @router.delete(
        "/members/{subject}",
        status_code=204,
        responses=error_responses(404, 409),
        name="remove_member",
        summary="Remove a member (owner only); their access ends immediately",
    )
    async def remove_member(project_id: UUID, request: Request, subject: str, connection: OwnerRemove) -> None:
        await ensure_not_archived(connection, project_id)
        if not (
            await connection.execute(
                select(memberships.c.subject).where(
                    memberships.c.project_id == project_id, memberships.c.subject == subject
                )
            )
        ).one_or_none():
            raise ApiException(404, "not_found", "No such member.")
        row = (await connection.execute(select(projects.c.owner_subject).where(projects.c.id == project_id))).one()
        if row.owner_subject == subject:
            raise ApiException(409, "member_is_owner", "The owner transfers ownership before stepping down.")
        await connection.execute(
            delete(memberships).where(memberships.c.project_id == project_id, memberships.c.subject == subject)
        )
        await connection.commit()
        await audit.write(
            project_id,
            "membership.remove",
            "success",
            {"subject": subject},
            target=subject,
            correlation_id=request_id_of(request.scope.get("state")),
        )

    @router.post(
        "/invitations",
        status_code=201,
        response_model=Invitation,
        name="create_invitation",
        summary="Invite a subject with a permitted role (owner only); single-use, expiring, identity-bound",
    )
    async def create_invitation(
        project_id: UUID, request: Request, body: InvitationIn, connection: OwnerInvite
    ) -> Invitation:
        await ensure_not_archived(connection, project_id)
        invited_by = await authorizer.subject(request)
        row = await connection.execute(
            insert(invitations)
            .values(
                project_id=project_id,
                subject=body.subject,
                role=body.role,
                invited_by=invited_by,
                expires_at=datetime.now(tz=UTC) + timedelta(days=INVITATION_TTL_DAYS),
            )
            .returning(*invitations.c)
        )
        await connection.commit()
        invitation = Invitation.model_validate(row.one()._asdict())
        await audit.write(
            project_id,
            "invitation.create",
            "success",
            {"subject": invitation.subject, "role": invitation.role, "invitation_id": str(invitation.invitation_id)},
            target=str(invitation.invitation_id),
            correlation_id=request_id_of(request.scope.get("state")),
        )
        return invitation

    @router.post(
        "/invitations/{invitation_id}/accept",
        status_code=201,
        response_model=Member,
        responses=error_responses(403, 404, 409, 410),
        name="accept_invitation",
        summary="Accept an invitation as the invited identity: creates the membership",
    )
    async def accept_invitation(project_id: UUID, invitation_id: UUID, request: Request, connection: Invited) -> Member:
        caller = await authorizer.subject(request)
        row = (
            await connection.execute(select(*invitations.c).where(invitations.c.invitation_id == invitation_id))
        ).one_or_none()
        if row is None or row.project_id != project_id:
            raise ApiException(404, "not_found", "No such invitation.")
        if row.subject != caller:
            raise ApiException(403, "forbidden", "This invitation was issued for a different identity.")
        if row.revoked_at is not None:
            raise ApiException(409, "invitation_revoked", "This invitation was revoked.")
        if row.accepted_at is not None:
            raise ApiException(409, "invitation_already_used", "This invitation has already been used.")
        if row.expires_at <= datetime.now(tz=UTC):
            raise ApiException(410, "invitation_expired", "This invitation has expired.")
        # Single-use, race-safe: the accepted_at write only lands while it is NULL.
        consumed = await connection.execute(
            update(invitations)
            .where(invitations.c.invitation_id == invitation_id, invitations.c.accepted_at.is_(None))
            .values(accepted_at=func.now())
        )
        if consumed.rowcount != 1:  # pragma: no cover - concurrent acceptance
            raise ApiException(409, "invitation_already_used", "This invitation has already been used.")
        inserted = await connection.execute(
            pg_insert(memberships)
            .values(project_id=project_id, subject=row.subject, role=row.role)
            .on_conflict_do_nothing()
            .returning(*memberships.c)
        )
        member_row = inserted.one_or_none()
        if member_row is None:
            raise ApiException(409, "already_a_member", "This subject is already a member of the project.")
        await connection.commit()
        member = Member.model_validate(member_row._asdict())
        await audit.write(
            project_id,
            "invitation.accept",
            "success",
            {"subject": member.subject, "role": member.role},
            target=member.subject,
            correlation_id=request_id_of(request.scope.get("state")),
        )
        return member

    @router.delete(
        "/invitations/{invitation_id}",
        status_code=204,
        responses=error_responses(404, 409),
        name="revoke_invitation",
        summary="Revoke an invitation (owner only)",
    )
    async def revoke_invitation(
        project_id: UUID, request: Request, invitation_id: UUID, connection: OwnerRevoke
    ) -> None:
        row = (
            await connection.execute(select(*invitations.c).where(invitations.c.invitation_id == invitation_id))
        ).one_or_none()
        if row is None or row.project_id != project_id:
            raise ApiException(404, "not_found", "No such invitation.")
        if row.accepted_at is not None:
            raise ApiException(409, "invitation_already_used", "This invitation has already been used.")
        await connection.execute(
            update(invitations).where(invitations.c.invitation_id == invitation_id).values(revoked_at=func.now())
        )
        await connection.commit()
        await audit.write(
            project_id,
            "invitation.revoke",
            "success",
            {"invitation_id": str(invitation_id)},
            target=str(invitation_id),
            correlation_id=request_id_of(request.scope.get("state")),
        )

    @router.post(
        "/transfer-ownership",
        response_model=Project,
        responses=error_responses(404, 409),
        name="transfer_ownership",
        summary="Transfer ownership to an existing member (owner only)",
    )
    async def transfer_ownership(
        project_id: UUID, request: Request, body: TransferIn, connection: OwnerTransfer
    ) -> Project:
        caller = await authorizer.subject(request)
        await ensure_not_archived(connection, project_id)
        target = (
            await connection.execute(
                select(memberships.c.subject).where(
                    memberships.c.project_id == project_id, memberships.c.subject == body.subject
                )
            )
        ).one_or_none()
        if target is None:
            raise ApiException(404, "not_found", "Ownership transfers to an existing member.")
        if body.subject == caller:
            raise ApiException(409, "cannot_transfer_to_self", "The owner cannot transfer ownership to themselves.")
        project_row = (
            await connection.execute(select(projects.c.owner_subject).where(projects.c.id == project_id))
        ).one()
        if project_row.owner_subject != caller:
            raise ApiException(403, "forbidden", "Only the project owner may transfer ownership.")
        await connection.execute(
            update(memberships)
            .where(memberships.c.project_id == project_id, memberships.c.subject == body.subject)
            .values(role="owner", updated_at=func.now())
        )
        await connection.execute(
            update(memberships)
            .where(memberships.c.project_id == project_id, memberships.c.subject == caller)
            .values(role="analyst", updated_at=func.now())
        )
        result = await connection.execute(
            update(projects)
            .where(projects.c.id == project_id)
            .values(owner_subject=body.subject, updated_at=func.now())
            .returning(*projects.c)
        )
        await connection.commit()
        await audit.write(
            project_id,
            "project.transfer",
            "success",
            {"from": caller, "to": body.subject},
            target=body.subject,
            correlation_id=request_id_of(request.scope.get("state")),
        )
        return Project.model_validate(result.one()._asdict())

    return router
