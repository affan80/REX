"""Apply and roll back migrations on Postgres, one context at a time.

Each context is a Postgres schema of the same name, with its own history table `<context>.rex_migrations`.
Rules the runner enforces:

* Every migration runs in its own transaction with `lock_timeout = 5s` and `statement_timeout = 5min`, so a
  migration that would queue behind a long lock fails fast instead of blocking the application. A file that
  starts with `-- rex:no-transaction` (one statement, such as `CREATE INDEX CONCURRENTLY`) runs outside a
  transaction with the same timeouts; if it fails, Postgres may leave an INVALID index to drop by hand.
* Before anything runs, every applied migration must still be on disk (MIG-UNKNOWN) with the same checksum
  (MIG-DRIFT): an applied file is never edited, a change is a new migration.
* A session advisory lock per context lets only one runner work on a context at a time.
* Rolling a context back to 0 drops its history table and then the schema without CASCADE, so a down file
  that leaves anything behind fails (MIG-FAILED) instead of hiding it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import asyncpg
from pydantic import SecretStr
from rex_shared_config import RexSettings

from rex_migrations.discover import NO_TRANSACTION, Migration, Plan

LOCK_TIMEOUT = "5s"
STATEMENT_TIMEOUT = "5min"
HISTORY = "rex_migrations"


class DatabaseSettings(RexSettings):
    """Connection settings, from the same `REX_POSTGRES_*` variables the dev stack's `.env` holds."""

    postgres_host: str = "127.0.0.1"
    postgres_port: int = 15432
    postgres_user: str = "rex"
    postgres_db: str = "rex"
    postgres_password: SecretStr


class MigrationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code} {detail}")
        self.code = code


async def connect(settings: DatabaseSettings) -> asyncpg.Connection:
    return await asyncpg.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        user=settings.postgres_user,
        password=settings.postgres_password.get_secret_value(),
        database=settings.postgres_db,
        server_settings={"application_name": "rex-migrations"},
    )


@asynccontextmanager
async def locked(connection: asyncpg.Connection, context: str) -> AsyncIterator[None]:
    key = f"rex_migrations:{context}"
    await connection.execute("SELECT pg_advisory_lock(hashtextextended($1, 0))", key)
    try:
        yield
    finally:
        await connection.execute("SELECT pg_advisory_unlock(hashtextextended($1, 0))", key)


async def applied(connection: asyncpg.Connection, context: str) -> dict[int, str]:
    """Applied version -> checksum; empty if the context was never migrated."""
    if await connection.fetchval("SELECT to_regclass($1)", f'"{context}".{HISTORY}') is None:
        return {}
    rows = await connection.fetch(f'SELECT version, checksum FROM "{context}".{HISTORY} ORDER BY version')
    return {row["version"]: row["checksum"] for row in rows}


def verify(context: str, done: dict[int, str], migrations: list[Migration]) -> None:
    known = {m.version: m for m in migrations}
    for version, checksum in sorted(done.items()):
        if version not in known:
            raise MigrationError("MIG-UNKNOWN", f"{context}: version {version:04d} is applied but not on disk")
        if known[version].checksum != checksum:
            raise MigrationError("MIG-DRIFT", f"{known[version].up}: changed after it was applied; add a new migration")


async def execute(connection: asyncpg.Connection, sql: str, label: Path, extra: str = "", *args: object) -> None:
    """Run one migration file (and the history change) with the timeouts, in a transaction unless it opts out."""
    try:
        if sql.lstrip().startswith(NO_TRANSACTION):
            await connection.execute(
                f"SET lock_timeout = '{LOCK_TIMEOUT}'; SET statement_timeout = '{STATEMENT_TIMEOUT}'"
            )
            try:
                await connection.execute(sql)
                if extra:
                    await connection.execute(extra, *args)
            finally:
                await connection.execute("RESET lock_timeout; RESET statement_timeout")
            return
        async with connection.transaction():
            await connection.execute(
                f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'; SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT}'"
            )
            await connection.execute(sql)
            if extra:
                await connection.execute(extra, *args)
    except asyncpg.PostgresError as error:
        raise MigrationError("MIG-FAILED", f"{label}: {type(error).__name__}: {error}") from error


async def status(connection: asyncpg.Connection, plan: Plan) -> dict[str, list[int]]:
    return {context: sorted(await applied(connection, context)) for context in sorted(plan.contexts)}


async def upgrade(connection: asyncpg.Connection, plan: Plan, context: str | None = None) -> list[Migration]:
    """Apply every pending migration (of one context, or of all), in version order. Returns what ran."""
    if context is not None and context not in plan.contexts:
        raise MigrationError("MIG-CONTEXT", f"{context}: no such context")
    ran: list[Migration] = []
    for name in [context] if context else sorted(plan.contexts):
        migrations = plan.contexts[name]
        async with locked(connection, name):
            done = await applied(connection, name)
            verify(name, done, migrations)
            if not done:
                await connection.execute(
                    f'CREATE SCHEMA IF NOT EXISTS "{name}"; CREATE TABLE IF NOT EXISTS "{name}".{HISTORY} ('
                    " version integer PRIMARY KEY, name text NOT NULL, checksum text NOT NULL,"
                    " applied_at timestamptz NOT NULL DEFAULT now())"
                )
            for migration in migrations:
                if migration.version in done:
                    continue
                record = f'INSERT INTO "{name}".{HISTORY} (version, name, checksum) VALUES ($1, $2, $3)'
                sql = migration.up.read_text(encoding="utf-8")
                await execute(
                    connection, sql, migration.up, record, migration.version, migration.name, migration.checksum
                )
                ran.append(migration)
    return ran


async def downgrade(connection: asyncpg.Connection, plan: Plan, context: str, to: int) -> list[Migration]:
    """Roll one context back to version `to` (0 removes it entirely), newest first. Returns what ran."""
    if context not in plan.contexts:
        raise MigrationError("MIG-CONTEXT", f"{context}: no such context")
    migrations = plan.contexts[context]
    if not 0 <= to <= len(migrations):
        raise MigrationError("MIG-TARGET", f"{context}: version {to} is not between 0 and {len(migrations)}")
    ran: list[Migration] = []
    async with locked(connection, context):
        done = await applied(connection, context)
        verify(context, done, migrations)
        for migration in reversed(migrations):
            if migration.version <= to or migration.version not in done:
                continue
            forget = f'DELETE FROM "{context}".{HISTORY} WHERE version = $1'
            await execute(
                connection, migration.down.read_text(encoding="utf-8"), migration.down, forget, migration.version
            )
            ran.append(migration)
        if to == 0 and done:
            await execute(
                connection, f'DROP TABLE "{context}".{HISTORY}; DROP SCHEMA "{context}"', Path(context) / "(schema)"
            )
    return ran
