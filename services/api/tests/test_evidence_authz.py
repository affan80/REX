"""The evidence view's allow path on the real database (issue #262).

The deny paths run without a database (tests/repo/test_artifacts_authz.py); this module
proves the authenticated, authorized read returns the project's rows through the real
Postgres path — connected as the least-privilege deployment role, which is also the
grant-matrix contract of issue #265.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from uuid import UUID

import asyncpg
import httpx
from fastapi import Request
from rex_api.app import create_api
from rex_api.settings import ApiSettings
from rex_service_kit.broker import InMemoryBroker


async def owner_fetch(database: dict[str, str], sql: str, *args: object) -> list[asyncpg.Record]:
    """Run one statement as the database owner (RLS bypasses only for seeding)."""
    connection = await asyncpg.connect(
        host=database["REX_POSTGRES_HOST"],
        port=int(database["REX_POSTGRES_PORT"]),
        user=database["REX_POSTGRES_USER"],
        password=database["REX_POSTGRES_PASSWORD"],
        database=database["REX_POSTGRES_DB"],
    )
    try:
        return await connection.fetch(sql, *args)
    finally:
        await connection.close()


Case = Callable[[httpx.AsyncClient], Awaitable[None]]
P1, P2 = uuid.uuid4(), uuid.uuid4()


class _FakeStorage:
    async def stream_put(self, key: str, stream, expected_size: int) -> int:  # noqa: ARG002
        return 0

    async def object_exists(self, bucket: str, key: str) -> bool:  # noqa: ARG002
        return False


class _AllowAll:
    async def authorize(self, request: Request, project_id: UUID, action: str, **_: object) -> None:  # noqa: ARG002
        return None


def run(settings: ApiSettings, case: Case) -> None:
    async def main() -> None:
        app = create_api(settings, _AllowAll(), broker=InMemoryBroker(), storage=_FakeStorage())
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                await case(client)

    asyncio.run(main())


def seed_evidence(database) -> None:  # noqa: ANN001 - the `database` fixture mapping
    async def seed() -> None:
        await owner_fetch(
            database,
            # Each row carries its own permit jti: one permit, one evidence row
            # (api.evidence.permit_jti is UNIQUE since migration 0007, issue #263).
            "INSERT INTO api.evidence (evidence_id, project_id, permit_jti, artifact_sha256, tool_name, "
            "result_hash, signed_at, signature, signer_kid) VALUES ($1, $2, $3, $4, $5, $6, 1, $7::bytea, 'kid'), "
            "($8, $9, gen_random_uuid(), $4, $5, $6, 1, $7::bytea, 'kid')",
            uuid.uuid4(),
            P1,
            uuid.uuid4(),
            "a" * 64,
            "yara",
            "b" * 64,
            b"\x00" * 64,
            uuid.uuid4(),
            P2,
        )

    asyncio.run(seed())


def test_an_authorized_evidence_read_returns_only_that_projects_rows(settings: ApiSettings, database) -> None:  # noqa: ANN001
    seed_evidence(database)

    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{P1}/evidence")
        assert response.status_code == 200, response.text
        rows = response.json()
        assert len(rows) == 1
        assert rows[0]["project_id"] == str(P1)
        assert all(row["project_id"] == str(P1) for row in rows)

    run(settings, case)


def test_the_evidence_view_denies_a_foreign_project_without_a_database_round_trip(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{P1}/evidence")
        assert (response.status_code, response.json()["code"]) == (403, "forbidden")

    # DenyAll (no authorizer configured): refused before the database is touched.
    async def main() -> None:
        app = create_api(settings, None, broker=InMemoryBroker(), storage=_FakeStorage())
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                await case(client)

    asyncio.run(main())
