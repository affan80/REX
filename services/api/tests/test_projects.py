"""Project CRUD and lifecycle end to end on the real dev stack (issue #345).

Acceptance criteria under test:
1. Authorized users can create and list projects they can access.
2. Project details and updates are scoped to membership and permitted role (the
   creator owns the project; #343 adds the full membership matrix).
3. Archived projects are read-only unless an explicit restore policy exists.
4. No cross-project enumeration or object-ID access is possible (the authz legs
   live in tests/security/test_projects_authz.py).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from uuid import uuid4

import httpx
from rex_api.app import create_api
from rex_api.authorization import DevTokenAuthorizer
from rex_api.settings import ApiSettings
from rex_service_kit.broker import InMemoryBroker

TOKEN_A = "token-a-directory-owner"
TOKEN_B = "token-b-second-owner"

Case = Callable[[httpx.AsyncClient], Awaitable[None]]


class FakeStreamingStorage:
    """Same fake the artifacts tests use: records stored keys, no network."""

    def __init__(self) -> None:
        self.stored: dict[str, int] = {}

    async def stream_put(self, key: str, stream, expected_size: int) -> int:
        self.stored[key] = expected_size
        return expected_size

    async def object_exists(self, bucket: str, key: str) -> bool:  # noqa: ARG002
        return key in self.stored


def client_for(
    settings: ApiSettings,
    tokens: dict[str, str | list[str]],
    *,
    with_pipeline: bool = False,
) -> httpx.AsyncClient:
    kwargs: dict = {"broker": InMemoryBroker(), "storage": FakeStreamingStorage()} if with_pipeline else {}
    app = create_api(settings, DevTokenAuthorizer(tokens), **kwargs)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://api")


def run(settings: ApiSettings, case: Case, *, tokens: dict[str, str | list[str]] | None = None) -> None:
    async def main() -> None:
        async with client_for(settings, tokens or {TOKEN_A: "*", TOKEN_B: "*"}) as client:
            await case(client)

    asyncio.run(main())


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_an_authorized_identity_creates_a_project_and_reads_it_back(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        created = await client.post("/v1/projects", json={"name": "Alpha"}, headers=auth(TOKEN_A))
        assert created.status_code == 201, created.text
        project = created.json()
        assert project["name"] == "Alpha"
        assert project["state"] == "active"
        assert project["description"] == ""
        assert project["owner_subject"] and len(project["owner_subject"]) == 32
        fetched = await client.get(f"/v1/projects/{project['id']}", headers=auth(TOKEN_A))
        assert fetched.status_code == 200
        assert fetched.json() == project

    run(settings, case)


def test_the_directory_lists_only_the_callers_projects(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        alpha = (await client.post("/v1/projects", json={"name": "Alpha"}, headers=auth(TOKEN_A))).json()
        beta = (await client.post("/v1/projects", json={"name": "Beta"}, headers=auth(TOKEN_B))).json()
        seen_a = (await client.get("/v1/projects", headers=auth(TOKEN_A))).json()
        seen_b = (await client.get("/v1/projects", headers=auth(TOKEN_B))).json()
        assert [p["id"] for p in seen_a["items"]] == [alpha["id"]]
        assert [p["id"] for p in seen_b["items"]] == [beta["id"]]
        assert alpha["id"] not in [p["id"] for p in seen_b["items"]]
        assert beta["id"] not in [p["id"] for p in seen_a["items"]]

    # Bounded identities: creation extends each token's own binding, so the directory
    # shows exactly what the caller created (a wildcard cannot enumerate at all).
    run(settings, case, tokens={TOKEN_A: [], TOKEN_B: []})


def test_the_directory_pagination_pages_through_every_project(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        for name in ("P1", "P2", "P3"):
            assert (await client.post("/v1/projects", json={"name": name}, headers=auth(TOKEN_A))).status_code == 201
        first = await client.get("/v1/projects", params={"limit": 2}, headers=auth(TOKEN_A))
        assert first.status_code == 200
        page_one = first.json()
        assert len(page_one["items"]) == 2
        assert page_one["next_cursor"] is not None
        second = await client.get(
            "/v1/projects", params={"limit": 2, "cursor": page_one["next_cursor"]}, headers=auth(TOKEN_A)
        )
        page_two = second.json()
        assert [p["name"] for p in page_two["items"]] == ["P3"]
        assert page_two["next_cursor"] is None
        assert {p["name"] for p in [*page_one["items"], *page_two["items"]]} == {"P1", "P2", "P3"}

    run(settings, case, tokens={TOKEN_A: [], TOKEN_B: []})


def test_update_changes_name_and_description(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = (await client.post("/v1/projects", json={"name": "Alpha"}, headers=auth(TOKEN_A))).json()
        patched = await client.patch(
            f"/v1/projects/{project['id']}",
            json={"name": "Alpha renamed", "description": "d"},
            headers=auth(TOKEN_A),
        )
        assert patched.status_code == 200
        body = patched.json()
        assert body["name"] == "Alpha renamed" and body["description"] == "d"
        assert body["updated_at"] > body["created_at"]

    run(settings, case)


def test_archive_makes_the_project_read_only(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        project = (await client.post("/v1/projects", json={"name": "Alpha"}, headers=auth(TOKEN_A))).json()
        pid = project["id"]
        note = await client.post(f"/v1/projects/{pid}/notes", json={"body": "pre-archive"}, headers=auth(TOKEN_A))
        assert note.status_code == 201

        archived = await client.post(f"/v1/projects/{pid}/archive", headers=auth(TOKEN_A))
        assert archived.status_code == 200
        assert archived.json()["state"] == "archived"

        # Read-only: the project row itself refuses further mutation.
        assert (await client.patch(f"/v1/projects/{pid}", json={"name": "x"}, headers=auth(TOKEN_A))).status_code == 409
        assert (await client.post(f"/v1/projects/{pid}/archive", headers=auth(TOKEN_A))).status_code == 409
        # Read-only: the project's resources refuse writes ...
        refused = await client.post(f"/v1/projects/{pid}/notes", json={"body": "post-archive"}, headers=auth(TOKEN_A))
        assert refused.status_code == 409
        assert refused.json()["code"] == "project_archived"
        # ... but keep serving reads.
        assert (await client.get(f"/v1/projects/{pid}", headers=auth(TOKEN_A))).status_code == 200
        assert (await client.get(f"/v1/projects/{pid}/notes", headers=auth(TOKEN_A))).status_code == 200

    run(settings, case)


def test_an_upload_to_an_archived_project_is_refused_before_the_body(settings: ApiSettings) -> None:
    async def main() -> None:
        async with client_for(settings, {TOKEN_A: "*"}, with_pipeline=True) as client:
            project = (await client.post("/v1/projects", json={"name": "Alpha"}, headers=auth(TOKEN_A))).json()
            pid = project["id"]
            assert (await client.post(f"/v1/projects/{pid}/archive", headers=auth(TOKEN_A))).status_code == 200
            # The lifecycle gate runs after the pure input validation but before a
            # single byte of the body is read or a slot is taken.
            response = await client.post(
                f"/v1/projects/{pid}/artifacts",
                content=b"x",
                headers={"x-rex-artifact-id": "art-archived", **auth(TOKEN_A)},
            )
            assert response.status_code == 409, response.text
            assert response.json()["code"] == "project_archived"

    asyncio.run(main())


def test_only_the_owner_updates_or_archives_a_project(settings: ApiSettings) -> None:
    """The creator's subject owns the project: another identity bound to the same
    project id can read it but cannot update or archive it (#343 extends this to
    the full membership role matrix)."""

    async def main() -> None:
        created: dict
        async with client_for(settings, {TOKEN_A: "*"}) as client:
            created = (await client.post("/v1/projects", json={"name": "Alpha"}, headers=auth(TOKEN_A))).json()
        pid = created["id"]
        # TOKEN_B is bound to exactly this project: it may read it, but it did not
        # create it, so the owner gate refuses every mutating lifecycle action.
        async with client_for(settings, {TOKEN_B: pid}) as second:
            assert (await second.get(f"/v1/projects/{pid}", headers=auth(TOKEN_B))).status_code == 200
            denied_patch = await second.patch(f"/v1/projects/{pid}", json={"name": "hijacked"}, headers=auth(TOKEN_B))
            assert denied_patch.status_code == 403
            denied_archive = await second.post(f"/v1/projects/{pid}/archive", headers=auth(TOKEN_B))
            assert denied_archive.status_code == 403
        # The owner can still update and archive afterwards.
        async with client_for(settings, {TOKEN_A: "*"}) as client:
            assert (
                await client.patch(f"/v1/projects/{pid}", json={"name": "still owner"}, headers=auth(TOKEN_A))
            ).status_code == 200

    asyncio.run(main())


def test_validation_rejects_bad_project_names(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        assert (await client.post("/v1/projects", json={"name": ""}, headers=auth(TOKEN_A))).status_code == 422
        assert (await client.post("/v1/projects", json={"name": "x" * 201}, headers=auth(TOKEN_A))).status_code == 422
        assert (
            await client.post("/v1/projects", json={"name": "ok", "unexpected": 1}, headers=auth(TOKEN_A))
        ).status_code == 422

    run(settings, case)


def test_an_unknown_project_is_a_404_not_a_crash(settings: ApiSettings) -> None:
    async def case(client: httpx.AsyncClient) -> None:
        missing = uuid4()
        response = await client.get(f"/v1/projects/{missing}", headers=auth(TOKEN_A))
        assert response.status_code == 404
        assert response.json()["code"] == "not_found"

    run(settings, case)
