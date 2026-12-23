#!/usr/bin/env python3
"""A read-only MCP server for the local dev database (issue #122).

Why this exists: `.mcp.json` needs a Postgres server for agents working against the local dev
stack. The official `@modelcontextprotocol/server-postgres` is archived and unmaintained, and
crystaldba/postgres-mcp is uninstallable from PyPI (its `pglast==7.2.0` pin does not resolve),
which would force its container into the agent trust boundary. This script instead is reviewed
in-tree, stdlib plus the already-pinned `asyncpg`, and is fail closed:

* it connects only as the `rex_readonly` role, which `scripts/dev_stack.py` provisions with
  SELECT-only grants (the app's read-write password is never read, not even present as a name),
* it connects only to 127.0.0.1 (the dev stack binds every port to loopback),
* it refuses to start without `--read-only` (the flag the agent policy guard pins in .mcp.json),
* every query runs inside a `READ ONLY` transaction with a statement timeout, so a bug here or
  in the role grants still cannot write,
* results are capped at MAX_ROWS rows so one query cannot flood the context window.

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio). Tools: `list_tables`,
`describe_table`, `run_query`. Run: `uv run python scripts/dev_postgres_mcp.py` (the .mcp.json
entry passes the credentials as `${VAR}` references; nothing is stored in the file).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any

import asyncpg

MAX_ROWS = 200
STATEMENT_TIMEOUT = "5s"
LOOPBACK_HOST = "127.0.0.1"
SERVER_INFO = {"name": "rex-dev-postgres", "version": "1.0.0"}

TOOLS = [
    {
        "name": "list_tables",
        "description": "List the tables and views of the dev database's public schema.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "describe_table",
        "description": "Show the columns (name, type, nullable, default) of one table or view.",
        "inputSchema": {
            "type": "object",
            "properties": {"table": {"type": "string", "description": "table or view name in public"}},
            "required": ["table"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_query",
        "description": (
            "Run one read-only SQL statement (SELECT, or any read-only expression) inside a "
            "READ ONLY transaction; writes are refused by the role and the transaction."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string", "description": "a single SQL statement"}},
            "required": ["sql"],
            "additionalProperties": False,
        },
    },
]


class ConfigError(Exception):
    """The configuration would point the server somewhere it must never go."""


def build_dsn(env: dict[str, str]) -> str:
    """The loopback DSN for the read-only role; refuses anything else (fail closed)."""
    host = env.get("REX_POSTGRES_HOST", LOOPBACK_HOST)
    if host != LOOPBACK_HOST:
        raise ConfigError(f"this server reads the local dev database only: host must be {LOOPBACK_HOST}")
    if not env.get("REX_POSTGRES_READONLY_PASSWORD"):
        raise ConfigError("REX_POSTGRES_READONLY_PASSWORD is missing; run `just dev-env` and reload the stack env")
    user = env.get("REX_POSTGRES_READONLY_USER", "rex_readonly")
    port = env.get("REX_POSTGRES_PORT", "15432")
    database = env.get("REX_POSTGRES_DB", "rex")
    return f"postgresql://{user}:{env['REX_POSTGRES_READONLY_PASSWORD']}@{LOOPBACK_HOST}:{port}/{database}"


class Postgres:
    """The three read tools. Every query runs inside its own READ ONLY transaction.

    `connect` is an async factory returning an asyncpg-like connection, injectable so the
    transaction guarantee is unit-testable without a database.
    """

    def __init__(self, connect: Any) -> None:
        self._connect_factory = connect
        self._connection: Any = None

    async def _connect(self) -> Any:
        if self._connection is None or getattr(self._connection, "closed", False):
            self._connection = await self._connect_factory()
            await self._connection.execute(f"SET statement_timeout = '{STATEMENT_TIMEOUT}'")
        return self._connection

    async def _select(self, sql: str, *args: str) -> dict[str, Any]:
        connection = await self._connect()
        async with connection.transaction(readonly=True):
            records = await connection.fetch(sql, *args)
        columns = list(records[0].keys()) if records else []
        rows = [
            [value if isinstance(value, (int, float, bool)) else str(value) for value in record] for record in records
        ]
        truncated = len(rows) > MAX_ROWS
        return {"columns": columns, "rows": rows[:MAX_ROWS], "truncated": truncated, "row_count": len(rows)}

    async def list_tables(self) -> dict[str, Any]:
        return await self._select(
            "SELECT table_name, table_type FROM information_schema.tables"
            " WHERE table_schema = 'public' ORDER BY table_name"
        )

    async def describe_table(self, table: str) -> dict[str, Any]:
        return await self._select(
            "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns"
            " WHERE table_schema = 'public' AND table_name = $1 ORDER BY ordinal_position",
            table,
        )

    async def run_query(self, sql: str) -> dict[str, Any]:
        return await self._select(sql)


def _text(payload: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(payload, default=str)}]}


def error_response(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


async def _call_tool(db: Postgres, arguments: dict[str, Any], name: str) -> dict[str, Any]:
    try:
        if name == "run_query":
            return _text(await db.run_query(str(arguments.get("sql", ""))))
        if name == "describe_table":
            return _text(await db.describe_table(str(arguments.get("table", ""))))
        if name == "list_tables":
            return _text(await db.list_tables())
        return {
            **_text({"error": f"unknown tool {name!r}; the server offers list_tables, describe_table, run_query"}),
            "isError": True,
        }
    except Exception as exc:  # noqa: BLE001 - a tool error must reach the model, not kill the server
        return {**_text({"error": f"{type(exc).__name__}: {exc}"}), "isError": True}


async def handle(message: dict[str, Any], db: Postgres) -> dict[str, Any] | None:
    """One JSON-RPC message in, the response out — or None for notifications and bad input."""
    if not isinstance(message, dict) or not isinstance(message.get("method"), str):
        return error_response(None, -32600, "invalid request")
    method, request_id = message["method"], message.get("id")
    if "id" not in message:  # a notification: acknowledged by doing nothing
        return None
    if method == "initialize":
        asked = message.get("params") or {}
        return _result(
            request_id,
            {
                "protocolVersion": asked.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        )
    if method == "tools/list":
        return _result(request_id, {"tools": TOOLS})
    if method == "tools/call":
        params = message.get("params") or {}
        return _result(request_id, await _call_tool(db, params.get("arguments") or {}, str(params.get("name", ""))))
    return error_response(request_id, -32601, f"method not found: {method}")


async def serve(db: Postgres) -> None:
    """Read newline-delimited JSON-RPC from stdin until EOF, answer on stdout."""
    loop = asyncio.get_running_loop()
    response: dict[str, Any] | None = None
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            return
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = error_response(None, -32767, "parse error: line is not JSON")
        else:
            response = await handle(message, db)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


def main() -> int:
    if "--read-only" not in sys.argv[1:]:
        print("dev-postgres-mcp: refuse to start without --read-only (the whole point of this server)", file=sys.stderr)
        return 2
    try:
        dsn = build_dsn(dict(os.environ))
    except ConfigError as exc:
        print(f"dev-postgres-mcp: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(serve(Postgres(lambda: asyncpg.connect(dsn, timeout=10))))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
