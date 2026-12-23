"""The repository's own migrations: apply everything, roll everything back, apply again (#134, REX_STACK_TESTS=1).

Every context must come back to nothing (its schema is dropped without CASCADE), so a down file that forgets an
object fails here, on a fresh Postgres + pgvector, before it can fail on a real database.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from rex_migrations import DatabaseSettings, connect, discover, downgrade, status, upgrade

REPO = Path(__file__).resolve().parents[3]


def test_the_repository_layout_has_no_problems() -> None:
    assert discover(REPO).problems == []


def test_every_context_applies_rolls_back_completely_and_applies_again(database: dict[str, str]) -> None:
    plan = discover(REPO)
    settings = DatabaseSettings(**{k.removeprefix("REX_").lower(): v for k, v in database.items()})

    async def round_trip() -> tuple[dict[str, list[int]], dict[str, list[int]], list[str], dict[str, list[int]]]:
        connection = await connect(settings)
        try:
            await upgrade(connection, plan)
            up = await status(connection, plan)
            for context in sorted(plan.contexts):
                await downgrade(connection, plan, context, 0)
            down = await status(connection, plan)
            left = await connection.fetch(
                "SELECT nspname FROM pg_namespace WHERE nspname = ANY($1::text[])", list(plan.contexts)
            )
            await upgrade(connection, plan)
            return up, down, [r["nspname"] for r in left], await status(connection, plan)
        finally:
            await connection.close()

    up, down, left, again = asyncio.run(round_trip())
    full = {context: [m.version for m in migrations] for context, migrations in plan.contexts.items()}
    assert up == full and again == full
    assert down == {context: [] for context in plan.contexts}
    assert left == []
