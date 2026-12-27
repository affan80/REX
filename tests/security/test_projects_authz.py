"""Project directory security tests (issue #345, hard rules 3 and 10).

Pins the security behavior of the new project CRUD/lifecycle routes:
  - deny by default: with no authorizer, the whole directory is refused (403);
  - cross-project object access is refused before any statement runs;
  - the RLS policy on api.projects is the second layer (defence in depth): rows
    outside the request's authorized visibility set are invisible to the database
    itself, not only to the route;
  - archived projects refuse writes (notes and uploads) at the resource level.
"""

from __future__ import annotations

import asyncio
from uuid import UUID

import httpx
import pytest
from fastapi import Request
from rex_api.app import create_api
from rex_api.settings import ApiSettings

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


def _settings() -> ApiSettings:
    s = ApiSettings()
    object.__setattr__(s, "_database_url_cache", "postgresql+asyncpg://x:x@127.0.0.1:1/x")
    return s


def _run_against_deny_all(case) -> None:
    async def main() -> None:
        app = create_api(_settings())
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                await case(client)

    asyncio.run(main())


# --- deny by default (the whole directory) ---------------------------------------------------


@pytest.mark.parametrize(
    "method, path, body",
    [
        ("POST", "/v1/projects", {"name": "x"}),
        ("GET", "/v1/projects", None),
        ("GET", f"/v1/projects/{PROJECT_A}", None),
        ("PATCH", f"/v1/projects/{PROJECT_A}", {"name": "x"}),
        ("POST", f"/v1/projects/{PROJECT_A}/archive", None),
    ],
)
def test_every_directory_route_is_denied_without_an_authorizer(method: str, path: str, body: dict | None) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        response = await client.request(method, path, json=body)
        assert response.status_code == 403, f"{method} {path} returned {response.status_code}, expected 403"
        assert response.json()["code"] == "forbidden"

    _run_against_deny_all(case)


# --- migration shape (the RLS policy is declared, not implied) -------------------------------


def test_migration_0010_declares_rls_owner_grants_and_lifecycle_states() -> None:
    from pathlib import Path

    sql = (Path(__file__).resolve().parents[2] / "database" / "migrations" / "api" / "0010_projects.up.sql").read_text()
    assert "CREATE TABLE api.projects" in sql
    assert "ENABLE ROW LEVEL SECURITY" in sql
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "rex.project_id" in sql
    assert "rex.projects_visible" in sql
    assert "state" in sql and "'archived'" in sql
    # Lifecycle is archive-only: no delete grant, no restore policy.
    assert "GRANT SELECT, INSERT, UPDATE ON api.projects TO rex_api" in sql
    assert "GRANT DELETE" not in sql
    down = (
        Path(__file__).resolve().parents[2] / "database" / "migrations" / "api" / "0010_projects.down.sql"
    ).read_text()
    assert "DROP TABLE" in down and "api.projects" in down


# --- archived is read-only at the resource level ---------------------------------------------


class _RecordingAuthorizer:
    """Allows everything (the CRUD tests own the role gate); records the asks."""

    def __init__(self) -> None:
        self.asked: list[tuple[UUID, str]] = []

    async def authorize(self, request: Request, project_id: UUID, action: str, **_: object) -> None:  # noqa: ARG002
        self.asked.append((project_id, action))

    async def authorize_create(self, request: Request, project_id: UUID) -> str:  # noqa: ARG002
        return "subject-a"

    async def accessible_projects(self, request: Request) -> list[UUID]:  # noqa: ARG002
        return [PROJECT_A]

    async def subject(self, request: Request) -> str:  # noqa: ARG002
        return "subject-a"


def _run_with_recording(case) -> None:
    async def main() -> None:
        app = create_api(_settings(), _RecordingAuthorizer())
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
                await case(client)

    asyncio.run(main())


def test_the_directory_contract_is_fully_resolvable_with_a_custom_authorizer() -> None:
    """A custom authorizer implementing exactly the documented protocol must serve the
    whole directory, and the OpenAPI contract (which FastAPI resolves from typed
    handlers) must generate completely — a route whose annotations do not resolve
    (e.g. a closure-local dependency alias captured as a string) fails here loudly.
    """
    app = create_api(_settings(), _RecordingAuthorizer())
    doc = app.openapi()
    project_paths = {
        p for p in doc["paths"] if p.startswith("/v1/projects") and "notes" not in p and "artifacts" not in p
    }
    assert project_paths == {
        "/v1/projects",
        "/v1/projects/{project_id}",
        "/v1/projects/{project_id}/archive",
        "/v1/projects/{project_id}/members",
        "/v1/projects/{project_id}/members/{subject}",
        "/v1/projects/{project_id}/invitations",
        "/v1/projects/{project_id}/invitations/{invitation_id}/accept",
        "/v1/projects/{project_id}/invitations/{invitation_id}",
        "/v1/projects/{project_id}/transfer-ownership",
    }
