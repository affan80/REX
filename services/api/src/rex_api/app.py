"""The API app: the service kit's app factory, a database engine, and the notes resource.

The artifacts/evidence routes (#77) join when a broker and a storage backend are provided:
``create_api(settings, broker=..., storage=...)`` wires the real NATS broker and S3 storage
in production; tests pass fakes. Without them the API serves health/readiness and notes only,
so existing deployments keep working unchanged.
"""

from __future__ import annotations

from fastapi import FastAPI
from rex_service_kit import create_app
from rex_service_kit.app import RouteLimit
from rex_service_kit.broker import Publisher
from rex_service_kit.ingestion import MAX_UPLOAD_BYTES
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from rex_api.artifacts import UPLOAD_TIMEOUT_SECONDS, AuditSink, artifacts_router
from rex_api.authorization import DenyAll, ProjectLifecycleAuthorizer
from rex_api.memberships import memberships_router
from rex_api.notes import notes_router
from rex_api.projects import projects_router
from rex_api.settings import ApiSettings

# The version of the public API document (docs/api/openapi.json), not of this package: SemVer, major = the /v1 path.
# Breaking changes need a new major and additive ones a new minor (scripts/check_api_breaking.py).
API_TITLE = "REX API"
API_VERSION = "1.5.0"  # 1.5.0: additive — the notes create 409 (archived write refusal) is declared (#418)


def create_api(
    settings: ApiSettings,
    authorizer: ProjectLifecycleAuthorizer | None = None,
    *,
    broker: Publisher | None = None,
    storage=None,  # noqa: ANN001 - StreamingStorage, kept optional for backwards compatibility
    otel_endpoint: str | None = None,
    audit_sink: AuditSink | None = None,
) -> FastAPI:
    engine = create_async_engine(settings.database_url, pool_size=5, max_overflow=5, pool_pre_ping=True)

    async def database_ready() -> None:
        async with engine.connect() as connection:
            if settings.require_unprivileged_db_role:
                # Issue #247: a superuser or BYPASSRLS role short-circuits every FORCE RLS
                # policy, so one SQL-injection or logic bug would read and write every
                # project. Refuse to serve rather than run unprotected.
                privileged = (
                    await connection.execute(
                        text(
                            "SELECT coalesce(rolsuper, false) OR coalesce(rolbypassrls, false) "
                            "FROM pg_roles WHERE rolname = current_user"
                        )
                    )
                ).scalar()
                if privileged:
                    raise RuntimeError(
                        "the API's database role must not be superuser or BYPASSRLS "
                        "(issue #247): provision a member of the rex_api group role "
                        "(NOSUPERUSER NOBYPASSRLS) or disable "
                        "REX_REQUIRE_UNPRIVILEGED_DB_ROLE consciously"
                    )
            await connection.execute(text("SELECT 1"))

    app = create_app(
        API_TITLE,
        API_VERSION,
        readiness_checks={"database": database_ready},
        on_shutdown=[engine.dispose],
        # Issue #273: the artifacts upload route carries its real 2 GB class and
        # its 3600 s window (the cap, not a watchdog, is the limit there); every
        # other route keeps the 1 MiB / 30 s defaults.
        route_limits=[
            RouteLimit(
                pattern=r"^/v1/projects/[^/]+/artifacts$",
                max_bytes=MAX_UPLOAD_BYTES,
                timeout_seconds=UPLOAD_TIMEOUT_SECONDS,
            )
        ],
    )
    app.include_router(notes_router(engine, authorizer or DenyAll()))
    app.include_router(projects_router(engine, authorizer or DenyAll(), audit_sink=audit_sink))
    app.include_router(memberships_router(engine, authorizer or DenyAll(), audit_sink=audit_sink))
    if broker is not None and storage is not None:
        app.include_router(
            artifacts_router(
                engine,
                broker,
                storage,
                authorizer or DenyAll(),
                otel_endpoint=otel_endpoint,
                audit_sink=audit_sink,
            )
        )
    return app
