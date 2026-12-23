"""The authorization contract every client must observe (issue #93, gate Phase 4).

One enforcement point: the API's ``ProjectAuthorizer``. Whatever speaks HTTP
to the API — the raw API surface, the Python SDK, the TypeScript SDK, the Go
CLI, or the web app — must see the same status and error code for the same
identity/project pair, with no client-specific bypass. This module pins the
contract itself, in-process, without the dev stack: the deny paths refuse
before the database is touched, so a real engine is not needed here.

The full matrix driven through all four real clients over real sockets,
including the allow path, lives in ``tests/integration/test_authz_conformance.py``
(the Compose lane).
"""

from __future__ import annotations

import asyncio
import importlib.util
from collections.abc import Awaitable, Callable
from pathlib import Path
from uuid import uuid4

import httpx

spec = importlib.util.spec_from_file_location(
    "_authz_conformance_api",
    Path(__file__).resolve().parents[1] / "integration" / "_authz_conformance_api.py",
)
assert spec is not None and spec.loader is not None
conformance_api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(conformance_api)

PROJECT_A = "00000000-0000-4000-8000-0000000000a1"
PROJECT_B = "00000000-0000-4000-8000-0000000000b2"
TOKEN_A = "conf-token-a"
TOKEN_B = "conf-token-b"


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


Case = Callable[[httpx.AsyncClient], Awaitable[None]]


def run(case: Case) -> None:
    """Run one case against the real app in-process (no dev stack needed)."""

    async def main() -> None:
        app = conformance_api.create_api_with({TOKEN_A: PROJECT_A, TOKEN_B: PROJECT_B})
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://api") as async_client:
            await case(async_client)

    asyncio.run(main())


def test_a_known_token_for_the_project_reaches_the_resource() -> None:
    async def case(client: httpx.AsyncClient) -> None:
        created = await client.post(
            f"/v1/projects/{PROJECT_A}/notes", json={"body": "conformance"}, headers=bearer(TOKEN_A)
        )
        # the deny paths refuse before the database; the allow path reaches it,
        # and without one the storage failure is a 500 — the authz outcome (not
        # 401, not 403) is the assertion here
        assert created.status_code == 500

    run(case)


def test_a_missing_token_is_unauthorized() -> None:
    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{PROJECT_A}/notes")
        assert (response.status_code, response.json()["code"]) == (401, "unauthorized")

    run(case)


def test_an_unknown_token_is_unauthorized() -> None:
    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{PROJECT_A}/notes", headers=bearer("not-a-real-token"))
        assert (response.status_code, response.json()["code"]) == (401, "unauthorized")

    run(case)


def test_a_wrong_scheme_is_unauthorized() -> None:
    async def case(client: httpx.AsyncClient) -> None:
        response = await client.get(f"/v1/projects/{PROJECT_A}/notes", headers={"Authorization": f"Basic {TOKEN_A}"})
        assert (response.status_code, response.json()["code"]) == (401, "unauthorized")

    run(case)


def test_a_token_bound_to_another_project_is_forbidden() -> None:
    async def case(client: httpx.AsyncClient) -> None:
        for method, url in (
            ("GET", f"/v1/projects/{PROJECT_B}/notes"),
            ("POST", f"/v1/projects/{PROJECT_B}/notes"),
            ("GET", f"/v1/projects/{PROJECT_B}/notes/{uuid4()}"),
        ):
            response = await client.request(method, url, json={"body": "x"}, headers=bearer(TOKEN_A))
            assert (response.status_code, response.json()["code"]) == (403, "forbidden"), url

    run(case)


def test_browser_origin_headers_bypass_nothing() -> None:
    """The web app goes through the same enforcement point: Origin/Referer
    and cookies are not credentials, and they change no outcome."""

    async def case(client: httpx.AsyncClient) -> None:
        browser_headers = {
            **bearer(TOKEN_B),
            "Origin": "http://localhost:3000",
            "Referer": "http://localhost:3000/projects",
            "Cookie": "session=forged-value",
        }
        foreign = await client.get(f"/v1/projects/{PROJECT_A}/notes", headers=browser_headers)
        assert (foreign.status_code, foreign.json()["code"]) == (403, "forbidden")
        anonymous = await client.get(f"/v1/projects/{PROJECT_A}/notes", headers={"Origin": browser_headers["Origin"]})
        assert (anonymous.status_code, anonymous.json()["code"]) == (401, "unauthorized")

    run(case)


def test_the_token_is_the_only_credential_that_matters() -> None:
    """A known token with browser headers behaves exactly like one without:
    identical enforcement for the web app and every other client."""

    async def case(client: httpx.AsyncClient) -> None:
        with_browser = await client.get(
            f"/v1/projects/{PROJECT_A}/notes",
            headers={**bearer(TOKEN_A), "Origin": "http://localhost:3000", "Cookie": "session=x"},
        )
        without_browser = await client.get(f"/v1/projects/{PROJECT_A}/notes", headers=bearer(TOKEN_A))
        assert with_browser.status_code == without_browser.status_code  # both reach the DB layer (500 here)

    run(case)


def test_the_error_contract_is_stable_across_deny_paths() -> None:
    """Every deny carries the API error contract: code, message, request id."""

    async def case(client: httpx.AsyncClient) -> None:
        for expected in (
            await client.get(f"/v1/projects/{PROJECT_A}/notes"),
            await client.get(f"/v1/projects/{PROJECT_A}/notes", headers=bearer(TOKEN_B)),
        ):
            body = expected.json()
            assert body["code"] in {"unauthorized", "forbidden"}
            assert body["message"]
            assert body["request_id"]
            assert expected.headers["X-Request-ID"] == body["request_id"]

    run(case)
