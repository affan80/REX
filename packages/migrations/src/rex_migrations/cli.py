"""`rex-migrate` / `python -m rex_migrations`: apply, roll back and inspect the migrations under database/migrations.

  check   the layout only (no database): names, up/down pairs, version gaps
  status  the applied versions of every context
  up      apply every pending migration (`--context` for one)
  down    roll one context back: `--context api --to 3` (`--to 0` removes the context)
  reset   roll every context back to 0, then apply everything again. Local development only: it refuses any
          host but this machine (MIG-RESET), so it can never wipe a shared database

Settings come from `REX_POSTGRES_HOST`, `_PORT`, `_USER`, `_DB` and `_PASSWORD` (the dev stack's `.env`); the
password is never printed. Exit codes: 0 done, 1 a layout problem or a failed migration, 2 a usage, settings,
connection or reset-guard error.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

import asyncpg
from pydantic import ValidationError
from rex_shared_config import validation_errors

from rex_migrations.discover import Plan, discover
from rex_migrations.runner import DatabaseSettings, MigrationError, connect, downgrade, status, upgrade

LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def parser() -> argparse.ArgumentParser:
    parse = argparse.ArgumentParser(prog="rex-migrate", description="REX database migrations")
    parse.add_argument("--root", type=Path, default=Path.cwd(), help="repository root (holds database/migrations)")
    commands = parse.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    commands.add_parser("status")
    up = commands.add_parser("up")
    up.add_argument("--context")
    down = commands.add_parser("down")
    down.add_argument("--context", required=True)
    down.add_argument("--to", type=int, required=True)
    commands.add_parser("reset")
    return parse


class ConnectFailed(Exception):
    pass


async def act(args: argparse.Namespace, plan: Plan, settings: DatabaseSettings) -> None:
    try:
        connection = await connect(settings)
    except (OSError, TimeoutError, asyncpg.PostgresError) as error:  # refused, timed out, or authentication failed
        raise ConnectFailed(type(error).__name__) from error
    try:
        if args.command == "status":
            for context, versions in (await status(connection, plan)).items():
                print(f"{context}: {' '.join(f'{v:04d}' for v in versions) or '(none)'}")
            return
        if args.command in {"down", "reset"}:
            contexts = [args.context] if args.command == "down" else sorted(plan.contexts)
            for context in contexts:
                for migration in await downgrade(connection, plan, context, args.to if args.command == "down" else 0):
                    print(f"{context} {migration.version:04d}_{migration.name} rolled back")
        if args.command in {"up", "reset"}:
            for migration in await upgrade(connection, plan, getattr(args, "context", None)):
                print(f"{migration.context} {migration.version:04d}_{migration.name} applied")
    finally:
        await connection.close()


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    plan = discover(args.root.resolve())
    if plan.problems:
        print("\n".join(plan.problems))
        return 1
    if args.command == "check":
        print(f"migrations OK: {len(plan.contexts)} contexts")
        return 0
    try:
        settings = DatabaseSettings()  # type: ignore[call-arg]  # the password comes from the environment
    except ValidationError as error:
        fields = ", ".join(f"{e['loc']}: {e['msg']}" for e in validation_errors(error))
        print(f"MIG-SETTINGS invalid or missing REX_POSTGRES_* settings ({fields})")
        return 2
    if args.command == "reset" and settings.postgres_host not in LOOPBACK:
        print(f"MIG-RESET refused: reset only runs against this machine, not {settings.postgres_host!r}")
        return 2
    try:
        asyncio.run(act(args, plan, settings))
    except MigrationError as error:
        print(error)
        return 1
    except ConnectFailed as error:
        where = f"{settings.postgres_host}:{settings.postgres_port}"
        print(f"MIG-CONNECT cannot connect to Postgres at {where} as {settings.postgres_user!r} ({error})")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
