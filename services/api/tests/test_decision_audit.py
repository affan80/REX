"""The authorization decision audit (issue #342, ADR-0009 condition 5).

Every decision the API's authorization wrapper makes — allow or deny, policy table
or dev bootstrap — leaves one append-only ``authz.decide`` record carrying the actor,
the operation, the project, the rule id and the policy fingerprint. Allow records are
written in the caller's transaction (commit/rollback together with the operation);
deny records are written in their own transaction so they survive the 403 and the
rolled-back request. A decision whose record cannot be written refuses the request.

Runs against real PostgreSQL with the least-privilege login role (REX_STACK_TESTS=1
or REX_EXTERNAL_POSTGRES); the fail-closed unit case runs without a database.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import Awaitable, Callable
from uuid import UUID, uuid4

import asyncpg
import httpx
import pytest
from fastapi import Request
from rex_api.app import create_api
from rex_api.authorization import DevTokenAuthorizer, _subject_for
from rex_api.settings import ApiSettings
from rex_service_kit import ApiException
from rex_service_kit.policy import POLICY_VERSION
from sqlalchemy.ext.asyncio import create_async_engine

OWNER = "audit-token-owner"
VIEWER = "audit-token-viewer"
BOOTSTRAP = "audit-token-bootstrap"
WILDCARD = "audit-token-wildcard"

P1, P2 = uuid4(), uuid4()

Case = Callable[[httpx.AsyncClient], Awaitable[None]]


def _request_for(token: str) -> Request:
    """A minimal ASGI request carrying one bearer credential."""
    return Request(
        {
            "type": "http",
            "method": "GET",
            "url": "http://api/x",
            "headers": [(b"authorization", f"Bearer {token}".encode())],
        }
    )


async def connect_owner(database: dict[str, str]) -> asyncpg.Connection:  # noqa: ANN201
    return await asyncpg.connect(
        host=database["REX_POSTGRES_HOST"],
        port=int(database["REX_POSTGRES_PORT"]),
        user=database["REX_POSTGRES_USER"],
        password=database["REX_POSTGRES_PASSWORD"],
        database=database["REX_POSTGRES_DB"],
    )


async def seed_memberships(database: dict[str, str]) -> None:
    """Seed the project rows and the owner/viewer memberships (owner role, RLS bypass)."""
    connection = await connect_owner(database)
    try:
        for project in (P1, P2):
            await connection.execute(
                "INSERT INTO api.projects (id, name, state, owner_subject) "
                "VALUES ($1, $2, 'active', $3) ON CONFLICT (id) DO NOTHING",
                project,
                f"audit-{project}",
                _subject_for(OWNER),
            )
        for subject, role in ((_subject_for(OWNER), "owner"), (_subject_for(VIEWER), "viewer")):
            await connection.execute(
                "INSERT INTO api.memberships (project_id, subject, role) VALUES ($1, $2, $3) "
                "ON CONFLICT (project_id, subject) DO UPDATE SET role = $3",
                P1,
                subject,
                role,
            )
    finally:
        await connection.close()


def read_decisions(database: dict[str, str], project_id: UUID) -> list[dict]:
    """The authz.decide records for one project, oldest first (read as the owner)."""

    async def query() -> list[dict]:
        connection = await connect_owner(database)
        try:
            rows = await connection.fetch(
                "SELECT actor, action, project_id, result, detail FROM api.audit_log "
                "WHERE action = 'authz.decide' AND project_id = $1 ORDER BY id",
                project_id,
            )
            return [dict(row) | {"detail": json.loads(row["detail"])} for row in rows]
        finally:
            await connection.close()

    return asyncio.run(query())


def run(settings: ApiSettings, database: dict[str, str], tokens: dict, case: Case) -> None:
    """The real app with a real DevTokenAuthorizer on the real database."""

    async def main() -> None:
        await seed_memberships(database)
        engine = create_async_engine(settings.database_url, pool_size=5, max_overflow=5)
        try:
            app = create_api(settings, DevTokenAuthorizer(tokens, engine=engine))
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
                async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                    await case(client)
        finally:
            await engine.dispose()

    asyncio.run(main())


def test_an_allowed_write_leaves_one_allow_decision_record(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    async def case(client: httpx.AsyncClient) -> None:
        created = await client.post(
            f"/v1/projects/{P1}/notes",
            json={"body": "audited"},
            headers={"Authorization": f"Bearer {OWNER}"},
        )
        assert created.status_code == 201, created.text

    run(api_settings, database, {OWNER: []}, case)

    decisions = read_decisions(database, P1)
    assert len(decisions) == 1, f"exactly one decision record expected: {decisions}"
    record = decisions[0]
    assert record["actor"] == _subject_for(OWNER)
    assert record["result"] == "allow"
    assert record["detail"]["operation"] == "notes.create"
    assert record["detail"]["rule_id"] == "notes.create.owner"
    # The policy fingerprint: 16 hex characters, not the placeholder constant.
    assert record["detail"]["policy_version"] != POLICY_VERSION
    assert re.fullmatch(r"[0-9a-f]{16}", record["detail"]["policy_version"])


def test_a_denied_write_is_audited_and_persists_nothing(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    async def case(client: httpx.AsyncClient) -> None:
        refused = await client.post(
            f"/v1/projects/{P1}/notes",
            json={"body": "should not exist"},
            headers={"Authorization": f"Bearer {VIEWER}"},
        )
        assert (refused.status_code, refused.json()["code"]) == (403, "forbidden")

    run(api_settings, database, {VIEWER: []}, case)

    decisions = read_decisions(database, P1)
    assert len(decisions) == 1, f"the deny must be audited exactly once: {decisions}"
    record = decisions[0]
    assert record["actor"] == _subject_for(VIEWER)
    assert record["result"] == "deny"
    assert record["detail"]["operation"] == "notes.create"
    assert record["detail"]["rule_id"] == "deny.no_table_entry.notes.create.viewer"

    async def count_notes() -> int:
        connection = await connect_owner(database)
        try:
            return await connection.fetchval("SELECT count(*) FROM api.notes WHERE project_id = $1", P1)
        finally:
            await connection.close()

    # The denied operation rolled back: nothing was written.
    assert asyncio.run(count_notes()) == 0


def test_an_unknown_operation_is_denied_and_audited(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    """A string that is not a policy operation denies by default (ADR-0009 condition 2)
    and the denial itself is audited with the policy fingerprint."""

    async def main() -> None:
        await seed_memberships(database)
        engine = create_async_engine(api_settings.database_url)
        authorizer = DevTokenAuthorizer({"audit-token-owner": []}, engine=engine)
        try:
            with pytest.raises(ApiException) as excinfo:
                await authorizer.authorize(_request_for(OWNER), P1, "notes.definitely-not-a-thing")
        finally:
            await engine.dispose()
        assert excinfo.value.status_code == 403, excinfo.value

    asyncio.run(main())

    decisions = read_decisions(database, P1)
    assert len(decisions) == 1, decisions
    assert decisions[0]["result"] == "deny"
    assert decisions[0]["detail"]["operation"] == "notes.definitely-not-a-thing"
    assert decisions[0]["detail"]["rule_id"] == "policy.unknown-operation"


def test_the_operator_bootstrap_binding_is_audited_with_its_own_rule(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    """A statically bound token (pre-membership deployments) allows through its own
    bootstrap decision, and that decision is audited too."""

    async def case(client: httpx.AsyncClient) -> None:
        created = await client.post(
            f"/v1/projects/{P1}/notes",
            json={"body": "bootstrap"},
            headers={"Authorization": f"Bearer {BOOTSTRAP}"},
        )
        assert created.status_code == 201, created.text

    run(api_settings, database, {BOOTSTRAP: str(P1)}, case)

    decisions = read_decisions(database, P1)
    assert [d["detail"]["rule_id"] for d in decisions] == ["dev.token.binding"]
    assert decisions[0]["result"] == "allow"


def test_the_dev_wildcard_is_audited_with_its_own_rule(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    async def case(client: httpx.AsyncClient) -> None:
        created = await client.post(
            f"/v1/projects/{P2}/notes",
            json={"body": "wildcard"},
            headers={"Authorization": f"Bearer {WILDCARD}"},
        )
        assert created.status_code == 201, created.text

    run(api_settings, database, {WILDCARD: "*"}, case)

    decisions = read_decisions(database, P2)
    assert [d["detail"]["rule_id"] for d in decisions] == ["dev.wildcard"]
    assert decisions[0]["result"] == "allow"


def test_an_unwritable_decision_record_refuses_the_request() -> None:
    """Fail closed (B1-5): with a database configured, an allow decision whose record
    cannot be written refuses the operation."""

    token = "audit-token-unit"
    # The engine points at a closed port: the decision needs no database (wildcard
    # binding), but its record does — the write fails and the request is refused.
    engine = create_async_engine("postgresql+asyncpg://rex:rex@127.0.0.1:1/rex", pool_size=1)
    authorizer = DevTokenAuthorizer({token: "*"}, engine=engine)
    try:
        with pytest.raises(OSError):
            asyncio.run(authorizer.authorize(_request_for(token), uuid.uuid4(), "notes.create"))
    finally:
        asyncio.run(engine.dispose())


def test_a_record_without_a_database_is_skipped_visibly() -> None:
    """The static-bindings deployment mode (no engine, production main.py wiring)
    has no audit persistence — the same capability boundary as the role gate.
    The decision stands; the skip is operator-visible (logged warning)."""

    token = "audit-token-unit"
    authorizer = DevTokenAuthorizer({token: "*"})
    decision = asyncio.run(authorizer.authorize(_request_for(token), uuid.uuid4(), "notes.create"))
    assert decision is not None and decision.rule_id == "dev.wildcard"


def test_the_decision_record_is_absent_without_a_decision(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    """A 401 (unknown token) denies before any decision: no identity, no record."""

    async def case(client: httpx.AsyncClient) -> None:
        refused = await client.get(
            f"/v1/projects/{P1}/notes",
            headers={"Authorization": "Bearer not-a-known-token"},
        )
        assert refused.status_code == 401

    run(api_settings, database, {OWNER: []}, case)

    assert read_decisions(database, P1) == []
