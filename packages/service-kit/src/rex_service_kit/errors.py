"""The shared `ApiError` contract (#41) on every error response. Bodies never echo input or internals."""

from __future__ import annotations

from http import HTTPStatus
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from rex_contracts.common.api_error import ApiError
from rex_shared_config import get_logger
from starlette.exceptions import HTTPException as StarletteHTTPException

_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    429: "too_many_requests",
}
_log = get_logger("rex_service_kit.errors")


class ApiException(Exception):
    """Raise this from a handler to return an `ApiError` with this status, code and message."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def request_id_of(scope_state: object) -> UUID | None:
    value = scope_state.get("request_id") if isinstance(scope_state, dict) else None
    return value if isinstance(value, UUID) else None


def error_response(status_code: int, code: str, message: str, request_id: UUID | None) -> JSONResponse:
    body = ApiError(code=code, message=message, request_id=request_id).model_dump(mode="json", exclude_none=True)
    headers = {"X-Request-ID": str(request_id)} if request_id else None
    return JSONResponse(body, status_code=status_code, headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    def respond(request: Request, status: int, code: str, message: str) -> JSONResponse:
        return error_response(status, code, message, request_id_of(request.scope.get("state")))

    @app.exception_handler(ApiException)
    async def _api(request: Request, exc: ApiException) -> JSONResponse:
        return respond(request, exc.status_code, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        return respond(request, 422, "invalid_request", "The request is not valid.")

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        phrase = HTTPStatus(exc.status_code).phrase if exc.status_code in HTTPStatus else "Error"
        return respond(request, exc.status_code, _CODES.get(exc.status_code, "http_error"), phrase)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        _log.error("unhandled_error", error_type=type(exc).__name__, path=request.url.path)
        return respond(request, 500, "internal_error", "Something went wrong.")
