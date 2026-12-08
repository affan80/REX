"""Exhaustive deny-by-default authorization tests (issue #29, hard rule 3).

Hard rule 3: deny by default. Authorization is checked per project and per operation.
Without a configured authorizer, every request to a project-scoped resource MUST be refused
with 403. This test exercises every HTTP method the API defines on project-scoped routes,
and verifies that the default ``create_api()`` (no authorizer argument) uses ``DenyAll``.

The existing ``test_notes.py`` tests notes behaviour with AllowAll and DenyAll; this test
makes the deny-by-default boundary explicit and exhaustive so a regression that adds a
default-allow path is caught immediately.
"""

from __future__ import annotations

import asyncio
from uuid import UUID

import httpx
import pytest
from rex_api.app import create_api
from rex_api.authorization import DenyAll
from rex_api.settings import ApiSettings
from rex_service_kit import ApiException


def _settings() -> ApiSettings:
    """Settings that do not need a real database: the authorizer runs before the DB."""
    s = ApiSettings()
    # Override the database URL so create_api does not try to connect.
    object.__setattr__(s, "_database_url_cache", "postgresql+asyncpg://x:x@127.0.0.1:1/x")
    return s


def _run_against_deny_all(case) -> None:
    """Run a test case against the API with no authorizer (DenyAll)."""

    async def main() -> None:
        app = create_api(_settings())
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                await case(client)

    asyncio.run(main())


PROJECT_ID = UUID("00000000-0000-4000-8000-000000000001")
NOTE_ID = UUID("00000000-0000-4000-8000-000000000002")


@pytest.mark.parametrize(
    "method, path",
    [
        ("GET", f"/v1/projects/{PROJECT_ID}/notes"),
        ("POST", f"/v1/projects/{PROJECT_ID}/notes"),
        ("GET", f"/v1/projects/{PROJECT_ID}/notes/{NOTE_ID}"),
    ],
)
def test_every_method_on_project_scoped_routes_is_denied(method: str, path: str) -> None:
    """DenyAll must return 403 for every HTTP method on every project-scoped route."""

    async def case(client: httpx.AsyncClient) -> None:
        response = await client.request(method, path, json={"body": "test"} if method == "POST" else None)
        assert response.status_code == 403, (
            f"{method} {path} returned {response.status_code}, expected 403 (deny by default)"
        )

    _run_against_deny_all(case)


def test_create_api_without_authorizer_uses_deny_all() -> None:
    """The default create_api() (no authorizer argument) must use DenyAll."""

    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{PROJECT_ID}/notes")
        assert response.status_code == 403

    _run_against_deny_all(case)


def test_deny_all_raises_for_every_action() -> None:
    """DenyAll.authorize must raise ApiException(403) for every action, not just some."""

    async def check() -> None:
        deny = DenyAll()
        for action in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            with pytest.raises(ApiException) as exc_info:
                await deny.authorize(request=None, project_id=PROJECT_ID, action=action)  # type: ignore[arg-type]
            assert exc_info.value.status_code == 403, (
                f"action {action}: status {exc_info.value.status_code}, expected 403"
            )

    asyncio.run(check())


def test_deny_all_message_does_not_leak_information() -> None:
    """The 403 body must not leak the project id, the action, or any internal detail."""
    import json

    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{PROJECT_ID}/notes")
        body = response.json()
        assert response.status_code == 403
        assert str(PROJECT_ID) not in json.dumps(body), "project id leaked in 403 body"
        assert body.get("code") == "forbidden"

    _run_against_deny_all(case)
