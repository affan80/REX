"""App factory: request id, size and time limits, health and readiness, graceful shutdown, ApiError handlers."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from rex_shared_config import get_logger
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from rex_service_kit.errors import ApiException, error_response, install_error_handlers, request_id_of
from rex_service_kit.openapi import error_responses, install_openapi

ReadinessCheck = Callable[[], Awaitable[None]]
DEFAULT_MAX_BODY_BYTES = 1024 * 1024
DEFAULT_REQUEST_TIMEOUT = 30.0
_CHECK_TIMEOUT = 2.0
_log = get_logger("rex_service_kit.app")


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope["headers"]:
        if key == name:
            return str(value.decode("latin-1"))
    return None


class RequestIdMiddleware:
    """Keeps a well-formed `X-Request-ID` (a UUID) and replaces anything else, so a caller cannot inject headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        try:
            request_id = UUID(_header(scope, b"x-request-id") or "")
        except ValueError:
            request_id = uuid4()
        scope.setdefault("state", {})["request_id"] = request_id

        async def with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                if not any(key.lower() == b"x-request-id" for key, _ in headers):
                    headers.append((b"x-request-id", str(request_id).encode()))
            await send(message)

        await self.app(scope, receive, with_id)


class SecurityHeadersMiddleware:
    """The browser-facing headers on every response (issue #256).

    The assessment found live API responses carrying only `server: uvicorn` and
    `x-request-id`: no nosniff, no frame options, no CSP for the docs UI, no HSTS.
    The API's JSON surface is not an HTML context, so nosniff/frame-options/referrer
    go on every response while the CSP is scoped to the one HTML surface (the
    Swagger UI at /docs, whose assets come from the pinned jsDelivr CDN). HSTS is
    opt-in: it is meaningful only when TLS terminates in front of the service.
    """

    DOCS_PREFIXES = ("/docs", "/redoc")
    DOCS_CSP = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "img-src 'self' data: https://cdn.jsdelivr.net; "
        "font-src 'self' https://cdn.jsdelivr.net; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )

    def __init__(self, app: ASGIApp, hsts_max_age: int = 0) -> None:
        self.app = app
        self.hsts_max_age = hsts_max_age

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        is_docs = any(path.startswith(prefix) for prefix in self.DOCS_PREFIXES)

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                names = {key.lower() for key, _ in headers}
                additions: list[tuple[bytes, bytes]] = []
                if b"x-content-type-options" not in names:
                    additions.append((b"x-content-type-options", b"nosniff"))
                if b"x-frame-options" not in names:
                    additions.append((b"x-frame-options", b"DENY"))
                if b"referrer-policy" not in names:
                    additions.append((b"referrer-policy", b"no-referrer"))
                if is_docs and b"content-security-policy" not in names:
                    additions.append((b"content-security-policy", self.DOCS_CSP.encode()))
                if self.hsts_max_age > 0 and b"strict-transport-security" not in names:
                    additions.append(
                        (b"strict-transport-security", f"max-age={self.hsts_max_age}; includeSubDomains".encode())
                    )
                headers.extend(additions)
            await send(message)

        await self.app(scope, receive, with_headers)


class BodyLimitMiddleware:
    """Rejects a body over the limit, by declared size and by bytes actually read (chunked uploads have no size)."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        too_large = ApiException(413, "payload_too_large", "The request body is too large.")
        declared = _header(scope, b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            rid = request_id_of(scope.get("state"))
            await error_response(413, too_large.code, too_large.message, rid)(scope, receive, send)
            return
        received = 0
        rejected = False

        async def limited() -> Message:
            nonlocal received, rejected
            message = await receive()
            if message["type"] == "http.request" and not rejected:
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    # FastAPI turns an exception raised while reading the body into a 400, so answer here, then
                    # tell the app the client has gone and drop whatever it tries to send afterwards.
                    rejected = True
                    rid = request_id_of(scope.get("state"))
                    await error_response(413, too_large.code, too_large.message, rid)(scope, receive, send)
                    return {"type": "http.disconnect"}
            return message

        async def guarded(message: Message) -> None:
            if not rejected:
                await send(message)

        await self.app(scope, limited, guarded)


class TimeoutMiddleware:
    """Ends a request that runs too long with a 504, unless the response has already started."""

    def __init__(self, app: ASGIApp, seconds: float) -> None:
        self.app = app
        self.seconds = seconds

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracking(message: Message) -> None:
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        limit = asyncio.timeout(self.seconds)
        try:
            async with limit:
                await self.app(scope, receive, tracking)
        except TimeoutError:
            if not limit.expired():
                raise
            if not started:
                rid = request_id_of(scope.get("state"))
                await error_response(504, "request_timeout", "The request took too long.", rid)(scope, receive, send)


def operation_id(route: APIRoute) -> str:
    """`<tag>_<route name>`: stable, readable names for generated SDK methods (`notes_list` becomes `notesList`)."""
    return f"{route.tags[0]}_{route.name}" if route.tags else route.name


def create_app(
    title: str,
    version: str,
    *,
    readiness_checks: Mapping[str, ReadinessCheck] | None = None,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
    hsts_max_age: int = 0,
    on_shutdown: Sequence[Callable[[], Awaitable[None]]] = (),
) -> FastAPI:
    checks = dict(readiness_checks or {})

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.shutting_down = False
        try:
            yield
        finally:
            app.state.shutting_down = True  # /readyz fails first, so a load balancer stops sending traffic
            for close in on_shutdown:
                await close()

    # 403 (deny by default), 500 and 504 can happen on any operation, so they are documented on all of them.
    app = FastAPI(
        title=title,
        version=version,
        lifespan=lifespan,
        responses=error_responses(403, 500, 504),
        generate_unique_id_function=operation_id,
    )
    install_openapi(app)
    app.state.shutting_down = False
    install_error_handlers(app)
    # Last added is outermost: the request id exists before any limit can reject a request,
    # and the security headers wrap every response the inner layers produce (issue #256).
    app.add_middleware(BodyLimitMiddleware, max_bytes=max_body_bytes)
    app.add_middleware(TimeoutMiddleware, seconds=request_timeout)
    app.add_middleware(RequestIdMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, hsts_max_age=hsts_max_age)

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    async def readyz(request: Request) -> JSONResponse:
        rid = request_id_of(request.scope.get("state"))
        not_ready = error_response(503, "not_ready", "The service is not ready.", rid)
        if app.state.shutting_down:
            return not_ready
        for name, check in checks.items():
            try:
                async with asyncio.timeout(_CHECK_TIMEOUT):
                    await check()
            except Exception as exc:
                _log.warning("readiness_check_failed", check=name, error_type=type(exc).__name__)
                return not_ready
        return JSONResponse({"status": "ready"})

    return app
