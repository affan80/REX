"""Who may touch a project. The identity provider is Keycloak OIDC (issue #341, ADR-0013);
the policy engine is the accepted ADR-0009 decision table.

Deny by default (hard rule 3): without a configured authorizer every project request is refused.

``DevTokenAuthorizer`` is the dev identity stand-in (issue #262): bearer tokens bound to
exactly one project each, configured as ``REX_DEV_TOKEN_BINDINGS`` (JSON token ->
project uuid). It exists so the real API process can run with enforcement on before the
OIDC identity carries subjects; production deployments do not set the binding and stay with
``DenyAll``.

The project directory routes (issue #345) need three capabilities on top of the
per-project ``authorize``: creating a project, enumerating the caller's projects, and
reading the caller's stable subject (the owner-role gate). They are declared as the
``ProjectDirectoryAuthorizer`` protocol; both in-repo authorizers implement it, and a
deployment's custom authorizer must too (``DenyAll`` keeps the whole directory refused).

Decision audit (issue #342, ADR-0009 condition 5): every decision this wrapper makes —
allow or deny, policy table or dev bootstrap — produces one append-only ``authz.decide``
record (actor, operation, project, ``rule_id``, result, ``policy_version``).

- A **deny** record is written in the wrapper's own transaction inside ``authorize`` —
  it must survive the 403 and the rolled-back request. If even that write fails, the
  request is still refused and an operator-visible breadcrumb notes the gap (B1-5).
- An **allow** record is written where the operation it authorized runs: routes pass
  ``defer_record=True`` and call ``granted.record_on(connection)`` inside their RLS
  transaction, so a mutating operation and its decision commit or roll back together;
  callers that authorize before opening any transaction (the streaming upload, the
  fail-fast evidence read) keep the default and the wrapper writes the record in its
  own transaction, still failing closed when that write fails.

A 401 — no identity — is not a decision and leaves no record. ``DenyAll`` refuses
before any policy evaluation and likewise produces none. An authorizer that does not
produce decision objects returns ``None`` and the routes skip the in-transaction
record; the in-repo ``DevTokenAuthorizer`` always produces one.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from fastapi import Request
from rex_service_kit import ApiException
from rex_service_kit.audit import write_audit
from rex_service_kit.db import project_scope
from rex_service_kit.errors import request_id_of
from rex_service_kit.policy import Decision, Operation, Project, Reason, Role, Subject, decide, policy_fingerprint
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

AUTHZ_DECIDE_ACTION = "authz.decide"  # the append-only decision record every audit carries


@dataclass(frozen=True)
class AuthorizedDecision:
    """A granted decision awaiting its audit record (issue #342).

    ``authorize`` returns it; the route that owns the operation's transaction calls
    ``record_on`` inside that transaction so the allow record commits (or rolls
    back) together with the operation the decision allowed.
    """

    subject: str
    project_id: UUID
    operation: str
    rule_id: str
    reason: str
    policy_version: str
    correlation_id: UUID | None = None  # the request id, when the caller had one

    async def record_on(self, connection: AsyncConnection) -> None:
        await write_audit(
            connection,
            actor=self.subject,
            action=AUTHZ_DECIDE_ACTION,
            project_id=self.project_id,
            result="allow",
            detail={
                "operation": self.operation,
                "rule_id": self.rule_id,
                "reason": self.reason,
                "policy_version": self.policy_version,
            },
            correlation_id=self.correlation_id,
        )


class ProjectAuthorizer(Protocol):
    async def authorize(
        self,
        request: Request,
        project_id: UUID,
        action: str,
        *,
        defer_record: bool = False,
    ) -> AuthorizedDecision | None:
        """Return the granted decision; raise `ApiException(403, ...)` otherwise.

        With ``defer_record=True`` the caller commits to writing the allow record
        inside its own transaction via ``granted.record_on(connection)`` (issue
        #342); with the default the record is written here, fail-closed. An
        authorizer that produces no decision objects returns ``None``."""


class ProjectDirectoryAuthorizer(Protocol):
    """The directory capabilities the project CRUD/lifecycle routes need (issue #345)."""

    async def authorize_create(self, request: Request, project_id: UUID) -> str:
        """Allow creating *this* project and return the creator's subject; refuse otherwise."""

    async def accessible_projects(self, request: Request) -> list[UUID]:
        """The projects this caller may see; refuse with 401/403 when it may not enumerate."""

    async def subject(self, request: Request) -> str:
        """The caller's stable, non-secret subject; refuse with 401/403 when there is none."""


class ProjectLifecycleAuthorizer(ProjectAuthorizer, ProjectDirectoryAuthorizer, Protocol):
    """The full surface a deployment's authorizer must satisfy to serve every route."""


def _subject_for(token: str) -> str:
    """A stable, non-secret subject for a bearer credential (rule 9: the token itself is
    never stored, logged or returned; only this one-way derivation is)."""
    return hashlib.sha256(token.encode()).hexdigest()[:32]


class DenyAll:
    """Denies everything without an identity resolution (rule 3). It never evaluates a
    policy decision — there is no subject or project to attribute — so it produces no
    ``authz.decide`` record; its refusals are the 403s themselves."""

    async def authorize(
        self,
        request: Request,
        project_id: UUID,
        action: str,
        *,
        defer_record: bool = False,  # noqa: ARG002
    ) -> AuthorizedDecision | None:
        raise ApiException(403, "forbidden", "You are not allowed to do that.")

    async def authorize_create(self, request: Request, project_id: UUID) -> str:  # noqa: ARG002
        raise ApiException(403, "forbidden", "You are not allowed to do that.")

    async def accessible_projects(self, request: Request) -> list[UUID]:  # noqa: ARG002
        raise ApiException(403, "forbidden", "You are not allowed to do that.")

    async def subject(self, request: Request) -> str:  # noqa: ARG002
        raise ApiException(403, "forbidden", "You are not allowed to do that.")


class DevTokenAuthorizer:
    """Dev identity stand-in: bearer tokens bound to exactly one project.

    Implements the ``ProjectLifecycleAuthorizer`` protocol (deny by default, rule 3):
    anything that is not a known bearer token for *this* project is refused
    with the same status and error-code contract every client maps:

    - ``Authorization: Bearer <known token>`` bound to the project -> allowed;
    - missing header, wrong scheme, or unknown token -> 401 ``unauthorized``;
    - a known token for another project -> 403 ``forbidden``.

    Creating a project (issue #345) extends the creating token's binding with the
    new project id, so the identity that bootstrapped a project keeps access to it.

    With an ``engine`` (issue #343), the authorizer also consults the live
    membership rows through the policy engine: the token's subject's per-project
    role (``api.memberships``) is read for EVERY request — nothing is cached, so a
    removed member loses access on their very next call, including an existing
    session (the dev bearer credential IS the session credential). The static env
    bindings remain honored as an operator bootstrap layer for pre-membership
    projects; product-level access control is the membership table.
    """

    def __init__(self, tokens: dict[str, str | list[str]], engine: AsyncEngine | None = None) -> None:
        # A binding value is one project uuid, a list of them, or "*" (dev wildcard:
        # this bearer token is trusted for any project — E2E harnesses that create a
        # fresh project per test). Anything else is a configuration error.
        self._projects: dict[str, list[UUID] | None] = {}
        for token, value in tokens.items():
            if value == "*":
                self._projects[token] = None  # wildcard
            elif isinstance(value, list):
                self._projects[token] = [UUID(item) for item in value]
            else:
                self._projects[token] = [UUID(value)]
        self._engine = engine

    @classmethod
    def from_env(cls, variable: str = "REX_DEV_TOKEN_BINDINGS") -> DevTokenAuthorizer | None:
        """Build from a JSON environment variable; None when it is unset or empty."""
        raw = os.environ.get(variable, "")
        if not raw:
            return None
        return cls(json.loads(raw))

    def _token_of(self, request: Request) -> str:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token or token not in self._projects:
            raise ApiException(401, "unauthorized", "Sign in to REX to use the API.")
        return token

    async def _membership_role(self, token: str, project_id: UUID) -> Role | None:
        """The subject's per-project role, read live in its own transaction (never
        cached, condition 4 of ADR-0009)."""
        if self._engine is None:
            return None
        async with self._engine.begin() as connection:
            await connection.execute(text("SELECT set_config('rex.subject', :s, true)"), {"s": _subject_for(token)})
            await connection.execute(text("SELECT set_config('rex.project_id', :p, true)"), {"p": str(project_id)})
            return (
                await connection.execute(
                    text("SELECT role FROM api.memberships WHERE project_id = :p AND subject = :s"),
                    {"p": str(project_id), "s": _subject_for(token)},
                )
            ).scalar()

    async def _write_deny(
        self,
        subject: str,
        project_id: UUID,
        operation: str,
        rule_id: str,
        reason: str,
        correlation_id: UUID | None = None,
    ) -> None:
        """A denied decision's record, written in the wrapper's own transaction so it
        survives the 403 and the rolled-back request (issue #342, condition 5).

        Without an engine the deployment has no audit persistence (the same
        capability boundary as the role gate): the refusal itself still stands.
        With an engine, a record that cannot be written still refuses the request
        and an operator-visible breadcrumb notes the gap."""
        if self._engine is None:
            logging.getLogger(__name__).warning(
                "authz.decide records unavailable: the authorizer has no database "
                "(static-bindings deployment); a denied %s on %s left no record",
                operation,
                project_id,
            )
            return
        detail = {
            "operation": operation,
            "rule_id": rule_id,
            "reason": reason,
            "policy_version": policy_fingerprint(),
        }
        try:
            async with self._engine.begin() as own, project_scope(own, project_id):
                await write_audit(
                    own,
                    actor=subject,
                    action=AUTHZ_DECIDE_ACTION,
                    project_id=project_id,
                    result="deny",
                    detail=detail,
                    correlation_id=correlation_id,
                )
        except Exception:
            logging.getLogger(__name__).exception(
                "authz.decide record for a denied %s on %s could not be written", operation, project_id
            )

    def _granted(
        self,
        subject: str,
        project_id: UUID,
        operation: str,
        rule_id: str,
        reason: str,
        correlation_id: UUID | None = None,
    ) -> AuthorizedDecision:
        """The allow decision the route records inside its own transaction."""
        return AuthorizedDecision(
            subject=subject,
            project_id=project_id,
            operation=operation,
            rule_id=rule_id,
            reason=reason,
            policy_version=policy_fingerprint(),
            correlation_id=correlation_id,
        )

    async def _record_allow_here(
        self,
        subject: str,
        project_id: UUID,
        operation: str,
        rule_id: str,
        reason: str,
        correlation_id: UUID | None = None,
    ) -> None:
        """The allow record for callers that authorize before opening any transaction.

        With an engine the write is fail-closed (B1-5): a record that cannot be
        written refuses the request. Without an engine the deployment runs the
        identity layer on static bindings only (no membership reads, no audit
        persistence — the same capability boundary as the role gate); the record
        is skipped with an operator-visible warning and the decision stands."""
        if self._engine is None:
            logging.getLogger(__name__).warning(
                "authz.decide records unavailable: the authorizer has no database "
                "(static-bindings deployment); %s on %s was allowed without a record",
                operation,
                project_id,
            )
            return
        async with self._engine.begin() as own, project_scope(own, project_id):
            await write_audit(
                own,
                actor=subject,
                action=AUTHZ_DECIDE_ACTION,
                project_id=project_id,
                result="allow",
                detail={
                    "operation": operation,
                    "rule_id": rule_id,
                    "reason": reason,
                    "policy_version": policy_fingerprint(),
                },
                correlation_id=correlation_id,
            )

    async def authorize(
        self,
        request: Request,
        project_id: UUID,
        action: str,
        *,
        defer_record: bool = False,
    ) -> AuthorizedDecision | None:
        token = self._token_of(request)  # a 401 here is not a decision: no identity, no record
        subject = _subject_for(token)
        allowed = self._projects[token]
        # The request's correlation id (issue #344): every decision record names the
        # request it was made in, via the service kit's x-request-id middleware.
        correlation = request_id_of(request.scope.get("state"))

        if allowed is None:  # dev wildcard: the harness's god token
            if not defer_record:
                await self._record_allow_here(subject, project_id, action, "dev.wildcard", Reason.ALLOWED, correlation)
            return self._granted(subject, project_id, action, "dev.wildcard", Reason.ALLOWED, correlation)
        if project_id in allowed:  # operator bootstrap binding (pre-membership deployments)
            if not defer_record:
                await self._record_allow_here(
                    subject, project_id, action, "dev.token.binding", Reason.ALLOWED, correlation
                )
            return self._granted(subject, project_id, action, "dev.token.binding", Reason.ALLOWED, correlation)

        # Membership-backed enforcement: the role comes from the live table and the
        # decision from the policy engine's declarative table (ADR-0009, rule 3).
        # The archived nuance stays at the route (the uniform 409 project_archived);
        # this is the role gate.
        try:
            operation = Operation(action)
        except ValueError:
            # An unknown operation is denied by default (condition 2, ADR-0009) and
            # the denial itself is audited with the policy fingerprint.
            await self._write_deny(
                subject, project_id, action, "policy.unknown-operation", Reason.DENIED_NO_TABLE_ENTRY, correlation
            )
            raise ApiException(403, "forbidden", "You are not allowed to do that.") from None
        role = await self._membership_role(token, project_id)
        decision: Decision = decide(
            Subject(id=subject, role=Role(role) if role else None),
            operation,
            Project(id=project_id, archived=False),
        )
        if not decision.allowed:
            await self._write_deny(subject, project_id, action, decision.rule_id, decision.reason, correlation)
            raise ApiException(403, "forbidden", "You are not allowed to do that.")
        if not defer_record:
            await self._record_allow_here(subject, project_id, action, decision.rule_id, decision.reason, correlation)
        return self._granted(subject, project_id, action, decision.rule_id, decision.reason, correlation)

    async def authorize_create(self, request: Request, project_id: UUID) -> str:
        token = self._token_of(request)
        allowed = self._projects[token]
        if allowed is not None:
            allowed.append(project_id)  # the creator keeps access to what it created
        return _subject_for(token)

    async def accessible_projects(self, request: Request) -> list[UUID]:
        token = self._token_of(request)
        allowed = self._projects[token]
        if allowed is None:
            # The wildcard exists so a harness can touch a fresh project without
            # pre-registering it; enumeration is not part of that deal.
            raise ApiException(
                400,
                "wildcard_not_enumerable",
                "This identity may access any project but cannot enumerate the directory.",
            )
        projects = set(allowed)  # the operator bootstrap layer
        if self._engine is not None:
            # Live membership rows: what this subject is a member of right now.
            async with self._engine.begin() as connection:
                await connection.execute(text("SELECT set_config('rex.subject', :s, true)"), {"s": _subject_for(token)})
                rows = (
                    await connection.execute(
                        text("SELECT DISTINCT project_id FROM api.memberships WHERE subject = :s"),
                        {"s": _subject_for(token)},
                    )
                ).scalars()
                projects.update(rows)
        return sorted(projects)

    async def subject(self, request: Request) -> str:
        return _subject_for(self._token_of(request))


__all__ = [
    "AuthorizedDecision",
    "DenyAll",
    "DevTokenAuthorizer",
    "ProjectAuthorizer",
    "ProjectDirectoryAuthorizer",
    "ProjectLifecycleAuthorizer",
]
