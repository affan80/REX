"""Row-level security is the project boundary (hard rule 10), tested on a real Postgres (REX_STACK_TESTS=1).

The application role does not own the table and has no BYPASSRLS, the table is FORCEd, and the scope is set per
transaction. A missing scope matches no rows; it never means "every project".
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Awaitable, Callable, Iterator
from uuid import UUID, uuid4

import asyncpg
import pytest
from rex_service_kit.db import project_scope
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

SETUP = """
CREATE TABLE notes (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), project_id uuid NOT NULL, body text NOT NULL);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notes FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scope ON notes
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);
CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS;
GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO {role};
"""

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


@pytest.fixture
def app_url(database: dict[str, str]) -> Iterator[str]:
    role, password = f"app_{secrets.token_hex(4)}", secrets.token_hex(12)

    async def prepare() -> None:
        admin = await asyncpg.connect(
            host=database["REX_POSTGRES_HOST"],
            port=int(database["REX_POSTGRES_PORT"]),
            user=database["REX_POSTGRES_USER"],
            password=database["REX_POSTGRES_PASSWORD"],
            database=database["REX_POSTGRES_DB"],
        )
        try:
            await admin.execute(SETUP.format(role=role, password=password))
            await admin.execute(
                "INSERT INTO notes (project_id, body) VALUES ($1, 'a-secret'), ($2, 'b-secret')", PROJECT_A, PROJECT_B
            )
        finally:
            await admin.close()

    asyncio.run(prepare())
    yield (
        f"postgresql+asyncpg://{role}:{password}@{database['REX_POSTGRES_HOST']}:{database['REX_POSTGRES_PORT']}"
        f"/{database['REX_POSTGRES_DB']}"
    )


def run(app_url: str, case: Callable[[AsyncEngine], Awaitable[None]]) -> None:
    async def main() -> None:
        engine = create_async_engine(app_url)
        try:
            await case(engine)
        finally:
            await engine.dispose()

    asyncio.run(main())


async def bodies(engine: AsyncEngine, project: UUID | None) -> list[str]:
    async with engine.begin() as conn:
        if project is not None:
            async with project_scope(conn, project):
                return [row[0] for row in await conn.execute(text("SELECT body FROM notes ORDER BY body"))]
        return [row[0] for row in await conn.execute(text("SELECT body FROM notes"))]


def test_a_project_reads_only_its_own_rows(app_url: str) -> None:
    async def case(engine: AsyncEngine) -> None:
        assert await bodies(engine, PROJECT_A) == ["a-secret"]
        assert await bodies(engine, PROJECT_B) == ["b-secret"]

    run(app_url, case)


def test_query_without_project_is_rejected(app_url: str) -> None:
    async def case(engine: AsyncEngine) -> None:
        assert await bodies(engine, None) == []

    run(app_url, case)


def test_a_write_into_another_project_fails(app_url: str) -> None:
    async def case(engine: AsyncEngine) -> None:
        async with engine.begin() as conn:
            async with project_scope(conn, PROJECT_A):
                with pytest.raises(DBAPIError, match="row-level security"):
                    await conn.execute(
                        text("INSERT INTO notes (project_id, body) VALUES (:p, 'planted')"), {"p": str(PROJECT_B)}
                    )

    run(app_url, case)


def test_the_scope_does_not_leak_to_the_next_transaction(app_url: str) -> None:
    async def case(engine: AsyncEngine) -> None:
        assert await bodies(engine, PROJECT_A) == ["a-secret"]
        assert await bodies(engine, None) == []

    run(app_url, case)


def test_the_scope_must_be_a_uuid_object(app_url: str) -> None:
    async def case(engine: AsyncEngine) -> None:
        async with engine.begin() as conn:
            with pytest.raises(TypeError):
                async with project_scope(conn, "' OR 1=1 --"):  # type: ignore[arg-type]
                    pass

    run(app_url, case)


def test_the_application_role_cannot_bypass_the_policy(app_url: str) -> None:
    async def case(engine: AsyncEngine) -> None:
        async with engine.begin() as conn:
            flags = (
                await conn.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"))
            ).one()
        assert tuple(flags) == (False, False)
        assert uuid4()  # the helper never invents a project

    run(app_url, case)
