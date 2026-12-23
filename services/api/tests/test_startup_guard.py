"""The startup guard against a privileged database role (issue #247).

The assessment proved the compose bootstrap user is a PostgreSQL superuser with
BYPASSRLS: every FORCE RLS policy short-circuits, `project_scope()` is decorative, and
one SQL-injection or logic bug reads and writes all projects. The fix: production sets
REX_REQUIRE_UNPRIVILEGED_DB_ROLE=1 and /readyz fails (the container never goes healthy)
when the configured role is superuser or BYPASSRLS. These tests run on the real database
(CI); they pin both directions of the guard through the real readiness endpoint.
"""

from __future__ import annotations

import asyncio

import httpx
from rex_api.app import create_api
from rex_api.settings import ApiSettings


def _settings(database: dict[str, str], *, guard: bool) -> ApiSettings:
    return ApiSettings(
        environment="production",
        postgres_host=database["REX_POSTGRES_HOST"],
        postgres_port=int(database["REX_POSTGRES_PORT"]),
        postgres_user=database["REX_POSTGRES_USER"],
        postgres_password=database["REX_POSTGRES_PASSWORD"],
        postgres_db=database["REX_POSTGRES_DB"],
        require_unprivileged_db_role=guard,
    )


def _readyz(settings: ApiSettings) -> tuple[int, str]:
    async def call() -> tuple[int, str]:
        app = create_api(settings)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                response = await client.get("/readyz")
        return response.status_code, response.json().get("code", "")

    return asyncio.run(call())


def test_the_owner_role_is_refused_when_the_guard_is_on(database) -> None:  # noqa: ANN001
    """The compose bootstrap user (superuser, BYPASSRLS) must never go healthy in production."""
    status, code = _readyz(_settings(database, guard=True))
    assert (status, code) == (503, "not_ready")


def test_the_least_privilege_role_serves_with_the_guard_on(settings: ApiSettings) -> None:
    """The documented deployment role (rex_api_login, NOSUPERUSER NOBYPASSRLS) passes."""
    status, code = _readyz(settings.model_copy(update={"require_unprivileged_db_role": True}))
    assert (status, code) == (200, "")


def test_the_guard_is_off_by_default_for_dev_stacks(database) -> None:  # noqa: ANN001
    """The dev compose bootstrap user stays allowed while the guard is not set."""
    status, _ = _readyz(_settings(database, guard=False))
    assert status == 200
