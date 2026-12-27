"""Audit integrity and permission behavior on the real database (issue #344).

The migration-content checks (test_audit_integrity.py) prove what the SQL declares;
this module proves what PostgreSQL actually enforces:

- the application login (a member of the `rex_api` group role) cannot UPDATE, DELETE
  or TRUNCATE the audit trail — not now and not after a code change that forgets the
  grant matrix;
- the table owner hits the append-only and no-TRUNCATE triggers;
- the auditor role reads every project but cannot write;
- production paths write records with the actor, action, target, project, outcome,
  correlation id and timestamp the issue requires.

Runs against real PostgreSQL with the least-privilege login role (REX_STACK_TESTS=1
or REX_EXTERNAL_POSTGRES).
"""

from __future__ import annotations

import asyncio
import json
import uuid

import asyncpg
import httpx
import pytest
from rex_api.app import create_api
from rex_api.authorization import DevTokenAuthorizer
from rex_api.settings import ApiSettings
from rex_service_kit.broker import InMemoryBroker
from sqlalchemy.ext.asyncio import create_async_engine

PROJECT = uuid.uuid4()

OWNER_TOKEN = "audit-perm-token"


def _app_url(settings: ApiSettings) -> str:
    """The application login's DSN in asyncpg's plain scheme."""
    password = settings.postgres_password.get_secret_value() if settings.postgres_password else ""
    return (
        f"postgresql://{settings.postgres_user}:{password}"
        f"@{settings.postgres_host}:{settings.postgres_port}/{settings.postgres_db}"
    )


async def _connect_owner(database: dict[str, str]) -> asyncpg.Connection:  # noqa: ANN001, ANN201
    return await asyncpg.connect(
        host=database["REX_POSTGRES_HOST"],
        port=int(database["REX_POSTGRES_PORT"]),
        user=database["REX_POSTGRES_USER"],
        password=database["REX_POSTGRES_PASSWORD"],
        database=database["REX_POSTGRES_DB"],
    )


async def _connect_login(url: str) -> asyncpg.Connection:  # noqa: ANN201
    return await asyncpg.connect(url)


def _expect_denied(excinfo: pytest.ExceptionInfo) -> None:  # noqa: ANN201
    error = excinfo.value
    sqlstate = getattr(error, "sqlstate", None)
    # 42501 insufficient_privilege (the grant matrix / RLS) or P0001 (the triggers).
    assert sqlstate in {"42501", "P0001"}, f"expected a denial, got {error!r}"


async def _seed_one_record(connection: asyncpg.Connection, project_id: uuid.UUID) -> None:
    """One audit row, written through the application role inside its RLS scope."""
    await connection.execute("SELECT set_config('rex.project_id', $1, false)", str(project_id))
    await connection.execute(
        "INSERT INTO api.audit_log (actor, action, project_id, result) VALUES ('rex-api', 'probe', $1, 'success')",
        project_id,
    )


def test_the_application_role_cannot_update_audit_history(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    async def main() -> None:
        connection = await _connect_login(_app_url(api_settings))
        try:
            await _seed_one_record(connection, PROJECT)
            with pytest.raises(asyncpg.PostgresError) as excinfo:
                await connection.execute("UPDATE api.audit_log SET action = 'tampered' WHERE project_id = $1", PROJECT)
            _expect_denied(excinfo)
        finally:
            await connection.close()

    asyncio.run(main())


def test_the_application_role_cannot_delete_audit_history(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    async def main() -> None:
        connection = await _connect_login(_app_url(api_settings))
        try:
            await _seed_one_record(connection, PROJECT)
            with pytest.raises(asyncpg.PostgresError) as excinfo:
                await connection.execute("DELETE FROM api.audit_log WHERE project_id = $1", PROJECT)
            _expect_denied(excinfo)
        finally:
            await connection.close()

    asyncio.run(main())


def test_the_application_role_cannot_truncate_audit_history(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    async def main() -> None:
        connection = await _connect_login(_app_url(api_settings))
        try:
            await _seed_one_record(connection, PROJECT)
            with pytest.raises(asyncpg.PostgresError) as excinfo:
                await connection.execute("TRUNCATE api.audit_log")
            _expect_denied(excinfo)
        finally:
            await connection.close()

    asyncio.run(main())


def test_the_owner_hits_the_append_only_triggers(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    """Even the table owner cannot rewrite history: migration 0002's triggers reject
    UPDATE and DELETE, migration 0008's trigger rejects TRUNCATE."""

    async def main() -> None:
        connection = await _connect_owner(database)
        try:
            await _seed_one_record(connection, PROJECT)
            with pytest.raises(asyncpg.PostgresError) as excinfo:
                await connection.execute("UPDATE api.audit_log SET action = 'tampered' WHERE project_id = $1", PROJECT)
            _expect_denied(excinfo)
            with pytest.raises(asyncpg.PostgresError) as excinfo:
                await connection.execute("DELETE FROM api.audit_log WHERE project_id = $1", PROJECT)
            _expect_denied(excinfo)
            with pytest.raises(asyncpg.PostgresError) as excinfo:
                await connection.execute("TRUNCATE api.audit_log")
            _expect_denied(excinfo)
        finally:
            await connection.close()

    asyncio.run(main())


def test_the_auditor_role_reads_every_project_but_cannot_write(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    login, password = f"auditor_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex

    async def main() -> None:
        owner = await _connect_owner(database)
        try:
            await _seed_one_record(owner, PROJECT)
            await owner.execute(f"CREATE ROLE {login} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS")
            await owner.execute(f"GRANT rex_auditor TO {login}")
        finally:
            await owner.close()

        auditor = await asyncpg.connect(
            host=database["REX_POSTGRES_HOST"],
            port=int(database["REX_POSTGRES_PORT"]),
            user=login,
            password=password,
            database=database["REX_POSTGRES_DB"],
        )
        try:
            # Cross-project read: the auditor policy sees every row without a scope.
            seen = await auditor.fetch("SELECT action FROM api.audit_log WHERE project_id = $1", PROJECT)
            assert [row["action"] for row in seen] == ["probe"]
            with pytest.raises(asyncpg.PostgresError) as excinfo:
                await auditor.execute(
                    "INSERT INTO api.audit_log (actor, action, project_id, result) "
                    "VALUES ('auditor', 'probe', $1, 'success')",
                    PROJECT,
                )
            _expect_denied(excinfo)
        finally:
            await auditor.close()

    asyncio.run(main())


class _FakeStorage:
    async def stream_put(self, key: str, stream, expected_size: int) -> int:  # noqa: ARG002, ANN001
        return 4

    async def object_exists(self, bucket: str, key: str) -> bool:  # noqa: ARG002, ANN001
        return False


def test_an_upload_writes_target_and_correlation(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    """The production upload path writes its audit record with the actor, action,
    target (the artifact id), project, outcome, correlation id and timestamp."""

    async def main() -> None:
        engine = create_async_engine(str(api_settings.database_url), pool_size=5, max_overflow=5)
        app = create_api(
            api_settings,
            DevTokenAuthorizer({OWNER_TOKEN: "*"}, engine=engine),
            broker=InMemoryBroker(),
            storage=_FakeStorage(),
        )
        # Diagnostics for CI-only failures: the unhandled-error handler logs only the
        # type, so this capture keeps the real exception for the assertion message.
        captured: list[Exception] = []
        # Which engine fails authentication? Probe both before the request, report both.
        from sqlalchemy import text as sa_text

        app_engine = create_async_engine(api_settings.database_url, pool_size=1)
        results: dict[str, str] = {}
        for label, target in (("authorizer", engine), ("app", app_engine)):
            try:
                async with target.connect() as probe:
                    await probe.execute(sa_text("SELECT 1"))
                results[label] = "auth ok"
            except Exception as exc:  # noqa: BLE001 - the probe IS the diagnostic
                results[label] = f"{type(exc).__name__}: {exc}"
        await app_engine.dispose()
        if any("auth ok" not in outcome for outcome in results.values()):
            url = api_settings.database_url
            raise AssertionError(
                f"engine auth mismatch: {results} | settings user={url.username} "
                f"host={url.host} port={url.port} db={url.database} "
                f"string-form-user={create_async_engine and __import__('sqlalchemy').engine.make_url(str(url)).username}"
            )

        @app.exception_handler(Exception)
        async def _capture(request: object, exc: Exception) -> object:  # noqa: ANN202
            captured.append(exc)
            from starlette.responses import JSONResponse

            return JSONResponse({"code": "internal_error", "message": str(exc)}, status_code=500)

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                uploaded = await client.post(
                    f"/v1/projects/{PROJECT}/artifacts",
                    content=b"\x7fELF",
                    headers={"x-rex-artifact-id": "audit-target-art", "Authorization": f"Bearer {OWNER_TOKEN}"},
                )
            assert uploaded.status_code == 201, uploaded.text + (f" | captured: {captured[-1]!r}" if captured else "")
        request_id = uploaded.headers.get("x-request-id")
        assert request_id, "the API stamps every response with x-request-id"
        await engine.dispose()

        owner = await _connect_owner(database)
        try:
            rows = await owner.fetch(
                "SELECT actor, action, target, result, detail, correlation_id, occurred_at "
                "FROM api.audit_log WHERE project_id = $1 AND action = 'artifact.ingest' ORDER BY id",
                PROJECT,
            )
            records = [dict(row) | {"detail": json.loads(row["detail"])} for row in rows]
            success = [row for row in records if row["result"] == "success"]
            assert success, f"the upload's success record is missing: {records}"
            record = success[-1]
            assert record["actor"] == "rex-api"
            assert record["target"] == "audit-target-art"
            assert record["correlation_id"] is not None and str(record["correlation_id"]) == request_id
            assert record["occurred_at"] is not None
        finally:
            await owner.close()

    asyncio.run(main())


def test_the_decision_record_carries_the_request_correlation_id(api_settings: ApiSettings, database) -> None:  # noqa: ANN001
    """The authz decision records (issue #342) are stamped with the request id."""

    async def main() -> None:
        engine = create_async_engine(str(api_settings.database_url), pool_size=5, max_overflow=5)
        app = create_api(api_settings, DevTokenAuthorizer({OWNER_TOKEN: "*"}, engine=engine), broker=InMemoryBroker())
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                created = await client.post(
                    f"/v1/projects/{PROJECT}/notes",
                    json={"body": "correlated"},
                    headers={"Authorization": f"Bearer {OWNER_TOKEN}"},
                )
            assert created.status_code == 201, created.text
        request_id = created.headers.get("x-request-id")
        assert request_id
        await engine.dispose()

        owner = await _connect_owner(database)
        try:
            row = await owner.fetchrow(
                "SELECT correlation_id FROM api.audit_log "
                "WHERE project_id = $1 AND action = 'authz.decide' ORDER BY id DESC LIMIT 1",
                PROJECT,
            )
            assert row is not None, "the decision record is missing"
            assert row["correlation_id"] is not None and str(row["correlation_id"]) == request_id
        finally:
            await owner.close()

    asyncio.run(main())
