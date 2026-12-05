"""The reference service on a real Postgres: every migration applied, and a login role that is not the table owner."""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import pytest
from rex_api.settings import ApiSettings
from rex_migrations import DatabaseSettings, connect, discover, upgrade

REPO = Path(__file__).resolve().parents[3]


@pytest.fixture
def settings(database: dict[str, str]) -> Iterator[ApiSettings]:
    """Migrations run as the owner; the service connects as a plain member of the `rex_api` group role."""
    login, password = f"svc_{secrets.token_hex(4)}", secrets.token_hex(12)

    async def prepare() -> None:
        owner = DatabaseSettings(**{k.removeprefix("REX_").lower(): v for k, v in database.items()})
        connection = await connect(owner)
        try:
            await upgrade(connection, discover(REPO))
            await connection.execute(f"CREATE ROLE {login} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS")
            await connection.execute(f"GRANT rex_api TO {login}")
        finally:
            await connection.close()

    asyncio.run(prepare())
    yield ApiSettings(
        environment="test",
        postgres_host=database["REX_POSTGRES_HOST"],
        postgres_port=int(database["REX_POSTGRES_PORT"]),
        postgres_user=login,
        postgres_password=password,
        postgres_db=database["REX_POSTGRES_DB"],
    )


async def owner_fetch(database: dict[str, str], sql: str, *args: object) -> list[asyncpg.Record]:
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
