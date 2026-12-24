"""API responses carry the browser-facing security headers (issue #256).

The assessment's finding: live responses carried only `server: uvicorn` and
`x-request-id` — no nosniff, no frame options, no CSP for the docs UI, no HSTS.
The web app set strong headers; the API set none. In-process through httpx's
ASGI transport, same as the rest of the app-factory suite.
"""

from __future__ import annotations

from fastapi import FastAPI
from rex_service_kit import ApiException, create_app
from starlette.testclient import TestClient


def build(**options: object) -> FastAPI:
    app = create_app("test-service", "1.0.0", **options)  # type: ignore[arg-type]

    @app.get("/boom")
    async def boom() -> None:
        raise ApiException(403, "forbidden", "You may not do that.")

    return app


def _client(app: FastAPI) -> TestClient:
    return TestClient(app)


def test_every_response_carries_nosniff_frame_options_and_referrer_policy() -> None:
    client = _client(build())
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_error_responses_carry_the_headers_too() -> None:
    """The headers wrap every response, including ones produced by the error handlers."""
    client = _client(build())
    response = client.get("/boom")
    assert response.status_code == 403
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_the_docs_ui_gets_a_conservative_csp() -> None:
    """Swagger UI is the only HTML surface: it gets a CSP scoped to its own assets."""
    client = _client(build())
    docs = client.get("/docs")
    assert docs.status_code == 200
    csp = docs.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "cdn.jsdelivr.net" in csp, "the swagger assets come from the pinned CDN"
    assert "frame-ancestors 'none'" in csp
    # The API's JSON surface is not an HTML context: no CSP needed there.
    health = client.get("/healthz")
    assert "content-security-policy" not in health.headers


def test_hsts_is_opt_in_and_on_every_response_when_enabled() -> None:
    """HSTS is meaningful only when TLS terminates in front; default deployments do not send it."""
    client = _client(build())
    assert "strict-transport-security" not in client.get("/healthz").headers

    secured = _client(build(hsts_max_age=63072000))
    header = secured.get("/healthz").headers["strict-transport-security"]
    assert "max-age=63072000" in header
    assert "includeSubDomains" in header
    # Also on the error paths: a downgraded response must not skip it.
    assert "strict-transport-security" in secured.get("/boom").headers
