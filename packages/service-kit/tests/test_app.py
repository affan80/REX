"""The app factory: error contract, request ids, limits, health and readiness. In-process through httpx's ASGI transport."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from uuid import UUID, uuid4

import httpx
from fastapi import FastAPI
from pydantic import BaseModel, Field
from rex_contracts.common.api_error import ApiError
from rex_service_kit import ApiException, create_app


class Item(BaseModel):
    name: str = Field(min_length=1, max_length=10)


def build(**options: object) -> FastAPI:
    app = create_app("test-service", "1.0.0", **options)  # type: ignore[arg-type]

    @app.post("/items")
    async def make(item: Item) -> Item:
        return item

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret internal detail /srv/app/db.py")

    @app.get("/denied")
    async def denied() -> None:
        raise ApiException(403, "forbidden", "You may not do that.")

    @app.get("/slow")
    async def slow() -> None:
        await asyncio.sleep(5)

    return app


def call(app: FastAPI, method: str, url: str, **kwargs: object) -> httpx.Response:
    async def go() -> httpx.Response:
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.request(method, url, **kwargs)  # type: ignore[arg-type]

    return asyncio.run(go())


def test_every_error_is_the_api_error_contract_with_the_request_id() -> None:
    response = call(build(), "GET", "/denied")
    body = ApiError.model_validate(response.json())
    assert (response.status_code, body.code) == (403, "forbidden")
    assert str(body.request_id) == response.headers["x-request-id"]


def test_validation_errors_do_not_echo_the_input() -> None:
    response = call(build(), "POST", "/items", json={"name": "x" * 50, "extra": "hunter2-secret"})
    body = ApiError.model_validate(response.json())
    assert (response.status_code, body.code) == (422, "invalid_request")
    assert "hunter2-secret" not in response.text


def test_unhandled_errors_are_a_generic_500_without_internals() -> None:
    response = call(build(), "GET", "/boom")
    body = ApiError.model_validate(response.json())
    assert (response.status_code, body.code) == (500, "internal_error")
    assert "secret internal" not in response.text and "/srv/app" not in response.text


def test_unknown_routes_and_methods_use_the_contract() -> None:
    assert ApiError.model_validate(call(build(), "GET", "/nope").json()).code == "not_found"
    assert ApiError.model_validate(call(build(), "DELETE", "/items").json()).code == "method_not_allowed"


def test_a_valid_request_id_is_kept_and_a_bad_one_is_replaced() -> None:
    mine = str(uuid4())
    assert call(build(), "GET", "/healthz", headers={"X-Request-ID": mine}).headers["x-request-id"] == mine
    replaced = call(build(), "GET", "/healthz", headers={"X-Request-ID": "not a uuid\r\nX: y"}).headers["x-request-id"]
    assert UUID(replaced)


def test_a_body_over_the_limit_is_rejected_by_declared_size() -> None:
    response = call(build(max_body_bytes=100), "POST", "/items", content=b"x" * 500)
    assert (response.status_code, response.json()["code"]) == (413, "payload_too_large")


def test_a_streamed_body_over_the_limit_is_rejected_without_a_content_length() -> None:
    async def chunks() -> AsyncIteratorBytes:
        for _ in range(10):
            yield b"x" * 50

    response = call(build(max_body_bytes=100), "POST", "/items", content=chunks())
    assert (response.status_code, response.json()["code"]) == (413, "payload_too_large")


def test_a_slow_request_times_out_with_the_contract() -> None:
    response = call(build(request_timeout=0.2), "GET", "/slow")
    assert (response.status_code, response.json()["code"]) == (504, "request_timeout")


def test_healthz_is_always_ok_and_readyz_runs_the_checks() -> None:
    assert call(build(), "GET", "/healthz").json() == {"status": "ok"}
    assert call(build(), "GET", "/readyz").status_code == 200

    async def down() -> None:
        raise ConnectionError("postgres at 10.0.0.5 refused")

    response = call(build(readiness_checks={"database": down}), "GET", "/readyz")
    assert (response.status_code, response.json()["code"]) == (503, "not_ready")
    assert "10.0.0.5" not in response.text


def test_readyz_fails_once_shutdown_starts() -> None:
    async def go() -> int:
        app = build()
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
                assert (await client.get("/readyz")).status_code == 200
                app.state.shutting_down = True
                return (await client.get("/readyz")).status_code

    assert asyncio.run(go()) == 503


def test_shutdown_callbacks_run_when_the_app_stops() -> None:
    closed: list[str] = []

    async def close() -> None:
        closed.append("pool")

    async def go() -> None:
        app = build(on_shutdown=[close])
        async with app.router.lifespan_context(app):
            assert closed == []

    asyncio.run(go())
    assert closed == ["pool"]


def test_the_openapi_document_is_served() -> None:
    assert call(build(), "GET", "/openapi.json").json()["info"]["title"] == "test-service"


AsyncIteratorBytes = Callable[[], Awaitable[bytes]]
