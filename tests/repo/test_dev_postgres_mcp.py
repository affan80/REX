"""The read-only Postgres MCP server for the local dev database (issue #122).

The server is a reviewed, in-repository stdlib+asyncpg script: no third-party MCP
distribution (the official one is archived; crystaldba/postgres-mcp is uninstallable
from PyPI — its pglast==7.2.0 pin does not resolve — and its container would put an
unreviewed binary in the agent trust boundary). Read-only is enforced twice: the
rex_readonly role grants SELECT only, and every query runs inside a READ ONLY
transaction. These tests pin the protocol surface and the fail-closed configuration;
tests/integration/test_postgres_mcp.py exercises the real server against the real
Postgres with the real role.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("dev_postgres_mcp", REPO / "scripts" / "dev_postgres_mcp.py")
assert SPEC is not None and SPEC.loader is not None
mcp = importlib.util.module_from_spec(SPEC)
sys.modules.setdefault("dev_postgres_mcp", mcp)
SPEC.loader.exec_module(mcp)


class Row:
    """Mirrors asyncpg.Record just enough: keys() plus iteration over values."""

    def __init__(self, mapping: dict[str, Any]) -> None:
        self._mapping = mapping

    def keys(self) -> list[str]:
        return list(self._mapping)

    def __iter__(self) -> Any:
        return iter(self._mapping.values())


class FakeConnection:
    """An asyncpg-like connection that records how it was driven."""

    def __init__(self, rows: list[Row] | None = None, error: Exception | None = None) -> None:
        self.executed: list[tuple[str, ...]] = []
        self.transaction_calls: list[dict[str, bool]] = []
        self.rows = rows if rows is not None else [Row({"n": 1})]
        self.error = error
        self.closed = False

    async def execute(self, sql: str) -> str:
        self.executed.append(("execute", sql))
        return "SET"

    def transaction(self, **kwargs: bool) -> FakeConnection:
        self.transaction_calls.append(kwargs)
        return self

    async def __aenter__(self) -> FakeConnection:
        return self

    async def __aexit__(self, *_: object) -> bool:
        return False

    async def fetch(self, sql: str, *args: str) -> list[Row]:
        self.executed.append(("fetch", sql, *args))
        if self.error is not None:
            raise self.error
        return self.rows

    def is_closed(self) -> bool:
        return self.closed


class FakeDB:
    """The server wired to a FakeConnection."""

    def __init__(self, rows: list[Row] | None = None, error: Exception | None = None) -> None:
        self.connection = FakeConnection(rows, error)
        self.db = mcp.Postgres(self._connect)

    async def _connect(self) -> FakeConnection:
        return self.connection


@pytest.fixture
def db() -> FakeDB:
    return FakeDB()


async def _call_tool(db: FakeDB, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    message = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    response = await mcp.handle(message, db.db)
    assert response is not None
    return response


def call_tool(db: FakeDB, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return asyncio.run(_call_tool(db, name, arguments))


# --- configuration is fail closed ----------------------------------------------------------------


def test_the_dsn_is_the_local_dev_database_with_the_readonly_role() -> None:
    env = {
        "REX_POSTGRES_PORT": "15432",
        "REX_POSTGRES_DB": "rex",
        "REX_POSTGRES_READONLY_USER": "rex_readonly",
        "REX_POSTGRES_READONLY_PASSWORD": "pw",
    }
    assert mcp.build_dsn(env) == "postgresql://rex_readonly:pw@127.0.0.1:15432/rex"


def test_a_non_loopback_host_is_refused() -> None:
    env = {
        "REX_POSTGRES_HOST": "10.1.2.3",
        "REX_POSTGRES_READONLY_PASSWORD": "pw",
    }
    with pytest.raises(mcp.ConfigError, match="127.0.0.1"):
        mcp.build_dsn(env)


def test_a_missing_readonly_password_is_refused() -> None:
    with pytest.raises(mcp.ConfigError, match="REX_POSTGRES_READONLY_PASSWORD"):
        mcp.build_dsn({})


def test_the_write_password_is_never_used() -> None:
    env = {
        "REX_POSTGRES_HOST": "127.0.0.1",
        "REX_POSTGRES_PASSWORD": "the-app-password",
        "REX_POSTGRES_READONLY_PASSWORD": "pw",
    }
    assert "the-app-password" not in mcp.build_dsn(env)


# --- the MCP protocol surface ---------------------------------------------------------------------


def test_initialize_echoes_the_client_protocol_version(db: FakeDB) -> None:
    response = asyncio.run(
        mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test"}},
            },
            db.db,
        )
    )
    assert response is not None and response["id"] == 1
    result = response["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["capabilities"] == {"tools": {}}
    assert result["serverInfo"]["name"].startswith("rex-")


def test_a_notification_gets_no_response(db: FakeDB) -> None:
    assert asyncio.run(mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, db.db)) is None


def test_tools_list_names_the_three_read_tools(db: FakeDB) -> None:
    response = asyncio.run(mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, db.db))
    names = [tool["name"] for tool in response["result"]["tools"]]
    assert names == ["list_tables", "describe_table", "run_query"]
    run_query = next(tool for tool in response["result"]["tools"] if tool["name"] == "run_query")
    assert run_query["inputSchema"]["required"] == ["sql"]


def test_run_query_executes_inside_a_readonly_transaction(db: FakeDB) -> None:
    response = call_tool(db, "run_query", {"sql": "SELECT 1"})
    assert db.connection.executed[-1] == ("fetch", "SELECT 1")
    assert db.connection.transaction_calls == [{"readonly": True}]
    payload = json.loads(response["result"]["content"][0]["text"])
    assert payload["rows"] == [[1]] and payload["truncated"] is False


def test_describe_table_and_list_tables_are_wired(db: FakeDB) -> None:
    call_tool(db, "list_tables", {})
    call_tool(db, "describe_table", {"table": "notes"})
    fetches = [entry for entry in db.connection.executed if entry[0] == "fetch"]
    assert len(fetches) == 2
    assert "information_schema.tables" in fetches[0][1]
    assert "information_schema.columns" in fetches[1][1] and fetches[1][2] == "notes"
    assert db.connection.transaction_calls == [{"readonly": True}, {"readonly": True}]


def test_an_unknown_tool_is_a_tool_error_not_a_crash(db: FakeDB) -> None:
    response = call_tool(db, "drop_database", {})
    assert response["result"]["isError"] is True


def test_a_failing_query_becomes_a_tool_error(db: FakeDB) -> None:
    db.connection.error = RuntimeError("relation does not exist")
    response = call_tool(db, "run_query", {"sql": "SELECT nope"})
    assert response["result"]["isError"] is True
    assert "Traceback" not in response["result"]["content"][0]["text"]


def test_an_unknown_method_is_a_jsonrpc_error(db: FakeDB) -> None:
    response = asyncio.run(mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "resources/list"}, db.db))
    assert response["error"]["code"] == -32601


def test_a_parse_error_is_a_jsonrpc_error_with_null_id() -> None:
    response = mcp.error_response(None, -32767, "parse error")
    assert response["error"]["code"] == -32767 and response["id"] is None


def test_large_results_are_capped(db: FakeDB) -> None:
    db.connection.rows = [Row({"n": i}) for i in range(500)]
    response = call_tool(db, "run_query", {"sql": "SELECT generate_series(1, 500)"})
    payload = json.loads(response["result"]["content"][0]["text"])
    assert len(payload["rows"]) == mcp.MAX_ROWS and payload["truncated"] is True
