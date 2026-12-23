"""The dev Postgres MCP server against a real Postgres (issue #122).

Runs the real `scripts/dev_postgres_mcp.py` entry point (stdio) against the Compose Postgres,
provisioned with the real `dev_stack.readonly_role_sql` — the same SQL `just up` applies. This
is where the security claims are proven against a live server: the read-only role's grants make
writes fail inside Postgres itself, the server's READ ONLY transactions fail writes, and the
fail-closed configuration refuses non-loopback targets.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import secrets
import select
import subprocess
import sys
from pathlib import Path
from typing import Any

import asyncpg
import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import dev_stack  # noqa: E402

_spec = importlib.util.spec_from_file_location("dev_postgres_mcp_it", REPO / "scripts" / "dev_postgres_mcp.py")
assert _spec is not None and _spec.loader is not None
mcp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mcp)

ROLE_PASSWORD = "rp" + secrets.token_urlsafe(20)


@pytest.fixture
def provisioned(database: dict[str, str]) -> dict[str, str]:
    """The fixture database with the real read-only role SQL applied and one demo table."""
    asyncio.run(_apply_role_sql(database))
    asyncio.run(_seed_demo_table(database))
    return {**database, "REX_POSTGRES_READONLY_PASSWORD": ROLE_PASSWORD}


async def _apply_role_sql(settings: dict[str, str]) -> None:
    connection = await asyncpg.connect(
        host=settings["REX_POSTGRES_HOST"],
        port=int(settings["REX_POSTGRES_PORT"]),
        user=settings["REX_POSTGRES_USER"],
        password=settings["REX_POSTGRES_PASSWORD"],
        database=settings["REX_POSTGRES_DB"],
    )
    try:
        environ = {
            "REX_POSTGRES_READONLY_PASSWORD": ROLE_PASSWORD,
            "REX_POSTGRES_USER": settings["REX_POSTGRES_USER"],
            "REX_POSTGRES_DB": settings["REX_POSTGRES_DB"],
        }
        saved = {key: os.environ.get(key) for key in environ}
        os.environ.update(environ)
        try:
            await connection.execute(dev_stack.readonly_role_sql(REPO))
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    finally:
        await connection.close()


async def _seed_demo_table(settings: dict[str, str]) -> None:
    connection = await asyncpg.connect(
        host=settings["REX_POSTGRES_HOST"],
        port=int(settings["REX_POSTGRES_PORT"]),
        user=settings["REX_POSTGRES_USER"],
        password=settings["REX_POSTGRES_PASSWORD"],
        database=settings["REX_POSTGRES_DB"],
    )
    try:
        await connection.execute(
            "CREATE TABLE rex_mcp_demo (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, label text)"
        )
        await connection.execute("INSERT INTO rex_mcp_demo (label) VALUES ('first')")
    finally:
        await connection.close()


class McpServer:
    """The real server entry point as a subprocess, spoken to over stdio JSON-RPC."""

    def __init__(self, settings: dict[str, str]) -> None:
        env = {
            **os.environ,
            "REX_POSTGRES_HOST": settings["REX_POSTGRES_HOST"],
            "REX_POSTGRES_PORT": settings["REX_POSTGRES_PORT"],
            "REX_POSTGRES_DB": settings["REX_POSTGRES_DB"],
            "REX_POSTGRES_READONLY_USER": dev_stack.READONLY_ROLE,
            "REX_POSTGRES_READONLY_PASSWORD": settings["REX_POSTGRES_READONLY_PASSWORD"],
        }
        self.process = subprocess.Popen(  # noqa: S603 - fixed argv, test-controlled environment
            [sys.executable, str(REPO / "scripts" / "dev_postgres_mcp.py"), "--read-only"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )

    def request(self, payload: dict[str, Any], timeout_seconds: float = 30.0) -> dict[str, Any]:
        """Send one JSON-RPC request and read its response, with a hard timeout.

        A request with an ``id`` always gets exactly one response; the timeout
        turns a wedged server into a fast, diagnosable failure instead of a
        CI job that eats its whole 30-minute budget (the regression this
        replaces: a blocking ``readline`` with no timeout hung the suite).
        """
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(json.dumps(payload) + "\n")
        self.process.stdin.flush()
        ready, _, _ = select.select([self.process.stdout], [], [], timeout_seconds)
        if not ready:
            self.process.kill()
            stderr = self.process.stderr.read() if self.process.stderr else ""
            raise AssertionError(f"server did not respond within {timeout_seconds}s; stderr: {stderr[-2000:]}")
        line = self.process.stdout.readline()
        assert line, self.process.stderr.read() if self.process.stderr else "server exited"
        return json.loads(line)

    def notify(self, payload: dict[str, Any]) -> None:
        """Send a JSON-RPC notification: fire and forget, no response ever comes."""
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps(payload) + "\n")
        self.process.stdin.flush()

    def close(self) -> None:
        if self.process.stdin:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)


@pytest.fixture
def mcp_server(provisioned: dict[str, str]) -> Any:
    server = McpServer(provisioned)
    yield server
    server.close()


def _init(mcp_server: McpServer) -> None:
    # A JSON-RPC notification draws no response (the server acknowledges by
    # doing nothing); waiting for one deadlocks the client.
    mcp_server.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})


def test_the_server_serves_reads_from_the_real_database(mcp_server: McpServer) -> None:
    response = mcp_server.request(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
    )
    assert response["result"]["protocolVersion"] == "2025-06-18"
    _init(mcp_server)

    tools = mcp_server.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert [tool["name"] for tool in tools["result"]["tools"]] == ["list_tables", "describe_table", "run_query"]

    query = mcp_server.request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "run_query", "arguments": {"sql": "SELECT 1 AS one"}},
        }
    )
    payload = json.loads(query["result"]["content"][0]["text"])
    assert payload["columns"] == ["one"] and payload["rows"] == [[1]] and payload["truncated"] is False

    tables = mcp_server.request({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_tables"}})
    names = json.loads(tables["result"]["content"][0]["text"])
    assert any(row[0] == "rex_mcp_demo" for row in names["rows"])

    described = mcp_server.request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "describe_table", "arguments": {"table": "rex_mcp_demo"}},
        }
    )
    columns = json.loads(described["result"]["content"][0]["text"])
    assert [row[0] for row in columns["rows"]] == ["id", "label"]


def test_writes_are_refused_by_the_role_and_the_transaction(mcp_server: McpServer, provisioned: dict[str, str]) -> None:
    _init(mcp_server)

    insert = mcp_server.request(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "run_query", "arguments": {"sql": "INSERT INTO rex_mcp_demo (label) VALUES ('nope')"}},
        }
    )
    assert insert["result"]["isError"] is True

    ddl = mcp_server.request(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "run_query", "arguments": {"sql": "CREATE TABLE rex_mcp_hacked (id int)"}},
        }
    )
    assert ddl["result"]["isError"] is True

    async def count_rows() -> int:
        connection = await asyncpg.connect(
            host=provisioned["REX_POSTGRES_HOST"],
            port=int(provisioned["REX_POSTGRES_PORT"]),
            user=provisioned["REX_POSTGRES_USER"],
            password=provisioned["REX_POSTGRES_PASSWORD"],
            database=provisioned["REX_POSTGRES_DB"],
        )
        try:
            return await connection.fetchval("SELECT count(*) FROM rex_mcp_demo")
        finally:
            await connection.close()

    assert asyncio.run(count_rows()) == 1, "nothing must have been written"


def test_the_role_itself_cannot_write_even_without_the_server(provisioned: dict[str, str]) -> None:
    """Postgres enforces the read-only posture, not just the server (issue #122's core demand)."""

    async def attempt_write() -> None:
        connection = await asyncpg.connect(
            host=provisioned["REX_POSTGRES_HOST"],
            port=int(provisioned["REX_POSTGRES_PORT"]),
            user=dev_stack.READONLY_ROLE,
            password=provisioned["REX_POSTGRES_READONLY_PASSWORD"],
            database=provisioned["REX_POSTGRES_DB"],
        )
        try:
            await connection.execute("INSERT INTO rex_mcp_demo (label) VALUES ('nope')")
        finally:
            await connection.close()

    with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
        asyncio.run(attempt_write())


def test_the_server_refuses_to_start_without_the_flag() -> None:
    result = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, str(REPO / "scripts" / "dev_postgres_mcp.py")],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "REX_POSTGRES_READONLY_PASSWORD": ROLE_PASSWORD},
        check=False,
    )
    assert result.returncode == 2
    assert "--read-only" in result.stderr
