"""The runner against a real Postgres + pgvector (REX_STACK_TESTS=1): apply, roll back, refuse what is unsafe (#134)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from rex_migrations import DatabaseSettings, MigrationError, connect, discover, downgrade, status, upgrade

INIT_UP = """CREATE TABLE api.items (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    embedding public.vector(3)
);
"""
INIT_DOWN = "DROP TABLE api.items;\n"
SIZE_UP = "ALTER TABLE api.items ADD COLUMN size bigint;\n"
SIZE_DOWN = "ALTER TABLE api.items DROP COLUMN size;\n"


def tree(root: Path, migrations: dict[str, str]) -> Path:
    for rel, text in migrations.items():
        path = root / "database" / "migrations" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def api_tree(root: Path, **extra: str) -> Path:
    return tree(
        root,
        {
            "api/0001_init.up.sql": INIT_UP,
            "api/0001_init.down.sql": INIT_DOWN,
            "api/0002_size.up.sql": SIZE_UP,
            "api/0002_size.down.sql": SIZE_DOWN,
            **extra,
        },
    )


def run(database: dict[str, str], action: Callable[[asyncpg.Connection], Awaitable[Any]]) -> Any:
    async def go() -> Any:
        connection = await connect(DatabaseSettings(**{k.removeprefix("REX_").lower(): v for k, v in database.items()}))
        try:
            return await action(connection)
        finally:
            await connection.close()

    return asyncio.run(go())


def query(database: dict[str, str], sql: str) -> list[asyncpg.Record]:
    return run(database, lambda c: c.fetch(sql))


def schema_exists(database: dict[str, str], name: str) -> bool:
    return bool(query(database, f"SELECT 1 FROM pg_namespace WHERE nspname = '{name}'"))


def test_upgrade_applies_every_migration_once(database: dict[str, str], tmp_path: Path) -> None:
    plan = discover(api_tree(tmp_path))
    applied = run(database, lambda c: upgrade(c, plan))
    assert [(m.context, m.version) for m in applied] == [("api", 1), ("api", 2)]
    run(database, lambda c: c.execute("INSERT INTO api.items (name, embedding, size) VALUES ('a', '[1,2,3]', 1)"))
    assert run(database, lambda c: status(c, plan)) == {"api": [1, 2]}
    assert run(database, lambda c: upgrade(c, plan)) == []


def test_a_full_rollback_removes_the_context_schema(database: dict[str, str], tmp_path: Path) -> None:
    plan = discover(api_tree(tmp_path))
    run(database, lambda c: upgrade(c, plan))
    rolled = run(database, lambda c: downgrade(c, plan, "api", 0))
    assert [m.version for m in rolled] == [2, 1]
    assert not schema_exists(database, "api")
    assert run(database, lambda c: status(c, plan)) == {"api": []}


def test_a_partial_rollback_stops_at_the_target(database: dict[str, str], tmp_path: Path) -> None:
    plan = discover(api_tree(tmp_path))
    run(database, lambda c: upgrade(c, plan))
    run(database, lambda c: downgrade(c, plan, "api", 1))
    columns = query(database, "SELECT column_name FROM information_schema.columns WHERE table_name = 'items'")
    assert sorted(r["column_name"] for r in columns) == ["embedding", "id", "name"]
    assert run(database, lambda c: status(c, plan)) == {"api": [1]}


def test_a_failing_migration_leaves_nothing_behind(database: dict[str, str], tmp_path: Path) -> None:
    broken = "CREATE TABLE api.half (id bigint);\nSELECT no_such_function();\n"
    files = {"api/0001_init.up.sql": INIT_UP, "api/0001_init.down.sql": INIT_DOWN}
    files |= {"api/0002_broken.up.sql": broken, "api/0002_broken.down.sql": "DROP TABLE api.half;\n"}
    plan = discover(tree(tmp_path, files))
    with pytest.raises(MigrationError) as error:
        run(database, lambda c: upgrade(c, plan))
    assert error.value.code == "MIG-FAILED" and "0002_broken" in str(error.value)
    assert not query(database, "SELECT 1 FROM pg_tables WHERE tablename = 'half'")
    assert run(database, lambda c: status(c, plan)) == {"api": [1]}


def test_an_edited_applied_migration_is_refused(database: dict[str, str], tmp_path: Path) -> None:
    root = api_tree(tmp_path)
    run(database, lambda c: upgrade(c, discover(root)))
    (root / "database/migrations/api/0001_init.up.sql").write_text(INIT_UP + "-- edited\n", encoding="utf-8")
    tree(root, {"api/0003_more.up.sql": "CREATE TABLE api.more (id bigint);\n", "api/0003_more.down.sql": ""})
    with pytest.raises(MigrationError) as error:
        run(database, lambda c: upgrade(c, discover(root)))
    assert error.value.code == "MIG-DRIFT"
    assert not query(database, "SELECT 1 FROM pg_tables WHERE tablename = 'more'")


def test_an_applied_version_missing_from_disk_is_refused(database: dict[str, str], tmp_path: Path) -> None:
    root = api_tree(tmp_path)
    run(database, lambda c: upgrade(c, discover(root)))
    for direction in ("up", "down"):
        (root / f"database/migrations/api/0002_size.{direction}.sql").unlink()
    with pytest.raises(MigrationError) as error:
        run(database, lambda c: upgrade(c, discover(root)))
    assert error.value.code == "MIG-UNKNOWN"


def test_a_rollback_that_leaves_objects_behind_fails(database: dict[str, str], tmp_path: Path) -> None:
    plan = discover(tree(tmp_path, {"api/0001_init.up.sql": INIT_UP, "api/0001_init.down.sql": "SELECT 1;\n"}))
    run(database, lambda c: upgrade(c, plan))
    with pytest.raises(MigrationError) as error:
        run(database, lambda c: downgrade(c, plan, "api", 0))
    assert error.value.code == "MIG-FAILED"
    assert schema_exists(database, "api")


def test_a_no_transaction_migration_can_build_an_index_concurrently(database: dict[str, str], tmp_path: Path) -> None:
    index = "-- rex:no-transaction\nCREATE INDEX CONCURRENTLY items_name ON api.items (name);\n"
    plan = discover(
        api_tree(
            tmp_path, **{"api/0003_index.up.sql": index, "api/0003_index.down.sql": "DROP INDEX api.items_name;\n"}
        )
    )
    run(database, lambda c: upgrade(c, plan))
    assert query(database, "SELECT 1 FROM pg_indexes WHERE indexname = 'items_name'")
    run(database, lambda c: downgrade(c, plan, "api", 2))
    assert not query(database, "SELECT 1 FROM pg_indexes WHERE indexname = 'items_name'")


def test_every_migration_runs_with_lock_and_statement_timeouts(database: dict[str, str], tmp_path: Path) -> None:
    probe = (
        "CREATE TABLE api.probe AS SELECT current_setting('lock_timeout') AS lock_timeout,"
        " current_setting('statement_timeout') AS statement_timeout;\n"
    )
    plan = discover(
        tree(tmp_path, {"api/0001_probe.up.sql": probe, "api/0001_probe.down.sql": "DROP TABLE api.probe;\n"})
    )
    run(database, lambda c: upgrade(c, plan))
    row = query(database, "SELECT * FROM api.probe")[0]
    assert (row["lock_timeout"], row["statement_timeout"]) == ("5s", "5min")


def test_two_runners_at_once_apply_each_migration_once(database: dict[str, str], tmp_path: Path) -> None:
    plan = discover(api_tree(tmp_path))
    settings = DatabaseSettings(**{k.removeprefix("REX_").lower(): v for k, v in database.items()})

    async def one() -> list[int]:
        connection = await connect(settings)
        try:
            return [m.version for m in await upgrade(connection, plan)]
        finally:
            await connection.close()

    async def both() -> list[list[int]]:
        return list(await asyncio.gather(one(), one()))

    results = asyncio.run(both())
    assert sorted(results) == [[], [1, 2]]


def test_contexts_have_separate_histories(database: dict[str, str], tmp_path: Path) -> None:
    root = api_tree(tmp_path)
    tree(
        root,
        {
            "scheduler/0001_jobs.up.sql": "CREATE TABLE scheduler.jobs (id bigint PRIMARY KEY);\n",
            "scheduler/0001_jobs.down.sql": "DROP TABLE scheduler.jobs;\n",
        },
    )
    plan = discover(root)
    run(database, lambda c: upgrade(c, plan))
    run(database, lambda c: downgrade(c, plan, "scheduler", 0))
    assert run(database, lambda c: status(c, plan)) == {"api": [1, 2], "scheduler": []}
    assert schema_exists(database, "api") and not schema_exists(database, "scheduler")


def test_upgrade_can_be_limited_to_one_context(database: dict[str, str], tmp_path: Path) -> None:
    root = api_tree(tmp_path)
    tree(
        root,
        {
            "scheduler/0001_jobs.up.sql": "CREATE TABLE scheduler.jobs (id bigint);\n",
            "scheduler/0001_jobs.down.sql": "DROP TABLE scheduler.jobs;\n",
        },
    )
    plan = discover(root)
    run(database, lambda c: upgrade(c, plan, "scheduler"))
    assert run(database, lambda c: status(c, plan)) == {"api": [], "scheduler": [1]}


def test_an_unknown_context_is_an_error(database: dict[str, str], tmp_path: Path) -> None:
    plan = discover(api_tree(tmp_path))
    with pytest.raises(MigrationError) as error:
        run(database, lambda c: downgrade(c, plan, "nope", 0))
    assert error.value.code == "MIG-CONTEXT"
