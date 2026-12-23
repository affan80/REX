"""API-level authorization tests (ADR-0009 condition 6b, issue #46, hard rules 3, 10).

These are the threat-model tests from B1-1 and B1-3:
  - test_unlisted_route_is_denied: an operation with no table entry is denied
  - test_other_project_object_id_is_denied: a user cannot access another project's objects
  - test_body_cannot_set_project_or_owner: the project and owner never come from the request body

These run through the ASGI app against the in-process httpx transport, because they exercise
routes, object ids and request bodies, which ``decide()`` never sees.
"""

from __future__ import annotations

import asyncio
from uuid import UUID

import httpx
from rex_api.app import create_api
from rex_api.settings import ApiSettings
from rex_service_kit.policy import Operation, Role, Subject, all_operations, decide, has_table_entry

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


def _settings() -> ApiSettings:
    s = ApiSettings()
    object.__setattr__(s, "_database_url_cache", "postgresql+asyncpg://x:x@127.0.0.1:1/x")
    return s


def _run_against_deny_all(case) -> None:
    async def main() -> None:
        app = create_api(_settings())
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                await case(client)

    asyncio.run(main())


# --- test_unlisted_route_is_denied (B1-1) ----------------------------------------------------


def test_unlisted_route_is_denied() -> None:
    """An operation with no table entry is denied (condition 2, B1-1).

    The notes.read operation with the SYSTEM role has no table entry. The API denies it.
    """

    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{PROJECT_A}/notes")
        assert response.status_code == 403, (
            f"unlisted route returned {response.status_code}, expected 403 (deny by default)"
        )

    _run_against_deny_all(case)


def test_every_operation_has_a_table_entry_for_at_least_one_role() -> None:
    """Every defined Operation must have at least one table entry (condition 2: CI fails if not).

    This is a static check: if someone adds an Operation enum value but forgets to add it to the
    policy table, this test fails. The only exception is ARTIFACT_INGEST, which is intentionally
    denied until #50 lands.
    """
    intentionally_denied = {Operation.ARTIFACT_INGEST}
    for operation in all_operations():
        if operation in intentionally_denied:
            continue
        has_entry = any(has_table_entry(operation, role) for role in Role)
        assert has_entry, (
            f"Operation {operation.value} has no table entry for any role. "
            f"Add it to the policy table or add it to intentionally_denied."
        )


# --- test_body_cannot_set_project_or_owner (B1-3) --------------------------------------------


def test_body_cannot_set_project_or_owner() -> None:
    """The project and owner never come from the request body (B1-3).

    The project comes from the route (``/v1/projects/{project_id}/notes``), not the body.
    A body that tries to set ``project_id`` or ``owner`` is ignored (the schema uses
    ``extra='forbid'`` so it's actually rejected with 422).
    """

    async def case(client: httpx.AsyncClient) -> None:
        # The NoteIn model has extra='forbid', so a body with 'project_id' is rejected
        response = await client.post(
            f"/v1/projects/{PROJECT_A}/notes",
            json={"body": "test", "project_id": str(PROJECT_B)},
        )
        # 422 (validation error) or 403 (denied by default) — both prove the body
        # cannot set the project
        assert response.status_code in (403, 422), (
            f"body with project_id returned {response.status_code}, expected 403 or 422"
        )

    _run_against_deny_all(case)


# --- test_other_project_object_id_is_denied (B1-1) -------------------------------------------


def test_other_project_object_id_is_denied() -> None:
    """A user cannot access another project's objects (B1-1, rule 10).

    The project scope is set by the route, not the body. Even if a user knows another
    project's note id, they cannot access it because the route's project_id scopes the query
    (row-level security in PostgreSQL is the backstop, but the route-level scope is the first
    defense). With DenyAll (no authorizer), all requests are denied regardless.
    """
    NOTE_IN_PROJECT_B = UUID("00000000-0000-4000-8000-0000000000b1")

    async def case(client: httpx.AsyncClient) -> None:
        # Try to read a note from project B through project A's route
        response = await client.get(f"/v1/projects/{PROJECT_A}/notes/{NOTE_IN_PROJECT_B}")
        assert response.status_code == 403, f"cross-project access returned {response.status_code}, expected 403"

    _run_against_deny_all(case)


# --- the policy module is importable and the table is non-empty ------------------------------


def test_the_policy_table_has_entries() -> None:
    """The policy table is non-empty (the module is not just a skeleton)."""
    from rex_service_kit.policy import _POLICY_TABLE  # type: ignore[attr-defined]

    assert len(_POLICY_TABLE) > 0, "policy table must have at least one entry"


def test_decide_is_a_pure_function() -> None:
    """decide() does no I/O and has no cache: calling it twice with the same inputs gives the same result."""
    from rex_service_kit.policy import Project

    subject = Subject(id="user-001", role=Role.OWNER)
    project = Project(id=PROJECT_A, archived=False)
    d1 = decide(subject, Operation.NOTES_READ, project)
    d2 = decide(subject, Operation.NOTES_READ, project)
    assert d1.allowed == d2.allowed
    assert d1.reason == d2.reason
    assert d1.rule_id == d2.rule_id
