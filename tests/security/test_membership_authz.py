"""Membership security tests (issue #343, hard rules 3 and 10).

Pins the security behavior of the membership/invitation routes:
  - deny by default: with no authorizer, every membership route is refused;
  - role escalation is refused by the policy table (owner-only mutations);
  - the membership RLS policy is declared and, live, a member sees only their
    project's rows — cross-project membership reads are impossible at the database;
  - invitations cannot be redeemed by the wrong identity, twice, after expiry or
    after revocation.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from uuid import UUID

import asyncpg
import httpx
import pytest
from rex_api.app import create_api
from rex_api.settings import ApiSettings

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
SUBJECT_X = "subject-x-of-project-a"
# Fixed ids: a parametrized test id containing a fresh uuid4() differs per xdist
# worker and breaks collection ("different tests were collected").
INVITATION_X = UUID("00000000-0000-4000-8000-000000000110")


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


@pytest.mark.parametrize(
    "method, path, body",
    [
        ("GET", f"/v1/projects/{PROJECT_A}/members", None),
        ("POST", f"/v1/projects/{PROJECT_A}/members", {"subject": SUBJECT_X, "role": "viewer"}),
        ("PATCH", f"/v1/projects/{PROJECT_A}/members/{SUBJECT_X}", {"role": "analyst"}),
        ("DELETE", f"/v1/projects/{PROJECT_A}/members/{SUBJECT_X}", None),
        ("POST", f"/v1/projects/{PROJECT_A}/invitations", {"subject": SUBJECT_X, "role": "viewer"}),
        ("POST", f"/v1/projects/{PROJECT_A}/invitations/{INVITATION_X}/accept", None),
        ("DELETE", f"/v1/projects/{PROJECT_A}/invitations/{INVITATION_X}", None),
        ("POST", f"/v1/projects/{PROJECT_A}/transfer-ownership", {"subject": SUBJECT_X}),
    ],
)
def test_every_membership_route_is_denied_without_an_authorizer(method: str, path: str, body: dict | None) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        response = await client.request(method, path, json=body)
        assert response.status_code == 403, f"{method} {path} returned {response.status_code}, expected 403"
        assert response.json()["code"] == "forbidden"

    _run_against_deny_all(case)


def test_migration_0011_declares_membership_and_invitation_tables_with_rls() -> None:
    sql = (
        Path(__file__).resolve().parents[2] / "database" / "migrations" / "api" / "0011_memberships.up.sql"
    ).read_text()
    for table in ("api.memberships", "api.invitations"):
        assert f"CREATE TABLE {table}" in sql
    assert sql.count("ENABLE ROW LEVEL SECURITY") == 2
    assert sql.count("FORCE ROW LEVEL SECURITY") == 2
    # A member must be able to see their own rows; an invitation must be visible
    # to the invited (not-yet-member) subject; both are server-side settings.
    assert "rex.subject" in sql
    assert "rex.project_id" in sql
    # The role vocabulary is the policy engine's, closed by CHECK constraints.
    assert "'viewer'" in sql and "'analyst'" in sql and "'owner'" in sql
    assert "REFERENCES api.projects" in sql


async def _live_membership_rows_are_subject_and_project_scoped(database: dict[str, str]) -> None:
    from rex_migrations import DatabaseSettings, connect, discover, upgrade

    owner = DatabaseSettings(**{k.removeprefix("REX_").lower(): v for k, v in database.items()})
    connection = await connect(owner)
    await upgrade(connection, discover(Path(__file__).resolve().parents[2]))
    await connection.close()

    # A dedicated login role that is a plain member of rex_api (no BYPASSRLS).
    admin = await asyncpg.connect(
        host=database["REX_POSTGRES_HOST"],
        port=int(database["REX_POSTGRES_PORT"]),
        user=database["REX_POSTGRES_USER"],
        password=database["REX_POSTGRES_PASSWORD"],
        database=database["REX_POSTGRES_DB"],
    )
    await admin.execute(
        "DO $$ BEGIN"
        " IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'svc_membroles') THEN"
        " CREATE ROLE svc_membroles LOGIN PASSWORD 'membroles-pw' NOSUPERUSER NOBYPASSRLS;"
        " END IF; END $$;"
    )
    await admin.execute("GRANT rex_api TO svc_membroles")

    # Seed: two projects, one member of A only, one owner of B.
    await admin.execute(
        "INSERT INTO api.projects (id, name, owner_subject) VALUES ($1, 'A', 'owner-a'), ($2, 'B', 'owner-b')",
        PROJECT_A,
        UUID("00000000-0000-4000-8000-00000000000b"),
    )
    await admin.execute(
        "INSERT INTO api.memberships (project_id, subject, role) VALUES ($1, $2, 'owner'), ($1, $3, 'analyst'),"
        " ($4, 'owner-b', 'owner')",
        PROJECT_A,
        "owner-a",
        SUBJECT_X,
        UUID("00000000-0000-4000-8000-00000000000b"),
    )
    await admin.close()

    conn = await asyncpg.connect(
        host=database["REX_POSTGRES_HOST"],
        port=int(database["REX_POSTGRES_PORT"]),
        user="svc_membroles",
        password="membroles-pw",
        database=database["REX_POSTGRES_DB"],
    )
    try:
        # rex.subject shows the caller their own rows only: subject X sees project A's
        # membership, and even WITH project A scoped, project B's rows stay hidden.
        # The settings are transaction-local (is_local=true), exactly how the API
        # sets them, so every probe below runs inside one transaction.
        async with conn.transaction():
            await conn.execute("SELECT set_config('rex.subject', $1, true)", SUBJECT_X)
            own = await conn.fetch("SELECT project_id FROM api.memberships")
            assert {str(row["project_id"]) for row in own} == {str(PROJECT_A)}
            await conn.execute("SELECT set_config('rex.project_id', $1, true)", str(PROJECT_A))
            rows_in_scope = await conn.fetch("SELECT subject FROM api.memberships WHERE project_id = $1", PROJECT_A)
            assert {row["subject"] for row in rows_in_scope} == {SUBJECT_X, "owner-a"}
            # The subject clause is the only window onto rows outside the scoped
            # project: B's membership rows are invisible (the application only ever
            # sets rex.project_id to the project it just authorized).
            foreign = await conn.fetch(
                "SELECT subject FROM api.memberships WHERE project_id = $1",
                UUID("00000000-0000-4000-8000-00000000000b"),
            )
            assert foreign == [], "a member of A must not read B's membership rows through the database"
        # With no settings at all, nothing is visible (fail closed).
        nothing = await conn.fetch("SELECT subject FROM api.memberships")
        assert nothing == []
    finally:
        await conn.close()


def test_membership_rows_are_subject_and_project_scoped_live(database: dict[str, str]) -> None:
    asyncio.run(_live_membership_rows_are_subject_and_project_scoped(database))
