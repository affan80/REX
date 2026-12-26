"""Who may touch a project. Identity (#3) and the policy engine (#7) are undecided, so this is an interface.

Deny by default (hard rule 3): without a configured authorizer every project request is refused.

``DevTokenAuthorizer`` is the dev identity stand-in (issue #262): bearer tokens bound to
exactly one project each, configured as ``REX_DEV_TOKEN_BINDINGS`` (JSON token ->
project uuid). It exists so the real API process can run with enforcement on before the
OIDC identity lands; production deployments do not set the binding and stay with
``DenyAll`` until the policy engine takes over.

The project directory routes (issue #345) need three capabilities on top of the
per-project ``authorize``: creating a project, enumerating the caller's projects, and
reading the caller's stable subject (the owner-role gate). They are declared as the
``ProjectDirectoryAuthorizer`` protocol; both in-repo authorizers implement it, and a
deployment's custom authorizer must too (``DenyAll`` keeps the whole directory refused).
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Protocol
from uuid import UUID

from fastapi import Request
from rex_service_kit import ApiException
from rex_service_kit.policy import Operation, Project, Role, Subject, decide
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine


class ProjectAuthorizer(Protocol):
    async def authorize(self, request: Request, project_id: UUID, action: str) -> None:
        """Return if allowed; raise `ApiException(403, ...)` otherwise."""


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
    async def authorize(self, request: Request, project_id: UUID, action: str) -> None:  # noqa: ARG002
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
        """The subject's per-project role, read live (never cached, condition 4 of ADR-0009)."""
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

    async def authorize(self, request: Request, project_id: UUID, action: str) -> None:  # noqa: ARG002
        token = self._token_of(request)
        allowed = self._projects[token]
        if allowed is None:  # dev wildcard: the harness's god token
            return
        if project_id in allowed:  # operator bootstrap binding (pre-membership deployments)
            return
        # Membership-backed enforcement: the role comes from the live table and the
        # decision from the policy engine's declarative table (ADR-0009, rule 3).
        # The archived nuance stays at the route (the uniform 409 project_archived);
        # this is the role gate.
        role = await self._membership_role(token, project_id)
        try:
            operation = Operation(action)
        except ValueError:
            # An unknown operation is denied by default (condition 2, ADR-0009).
            raise ApiException(403, "forbidden", "You are not allowed to do that.") from None
        decision = decide(
            Subject(id=_subject_for(token), role=Role(role) if role else None),
            operation,
            Project(id=project_id, archived=False),
        )
        if not decision.allowed:
            raise ApiException(403, "forbidden", "You are not allowed to do that.")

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
    "DenyAll",
    "DevTokenAuthorizer",
    "ProjectAuthorizer",
    "ProjectDirectoryAuthorizer",
    "ProjectLifecycleAuthorizer",
]
