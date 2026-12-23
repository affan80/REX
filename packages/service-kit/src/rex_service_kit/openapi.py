"""OpenAPI that tells the truth about errors (#86).

FastAPI documents a validation error as its own `HTTPValidationError`, but REX returns the contracts `ApiError`
for every failure. `install_openapi` rewrites the generated document so the two agree: every error response is
`ApiError`, the default FastAPI error schemas are gone, and an operation with a request body documents 413.
"""

from __future__ import annotations

from http import HTTPStatus
from typing import Any

from fastapi import FastAPI
from rex_contracts.common.api_error import ApiError

API_ERROR_REF = "#/components/schemas/ApiError"
_FASTAPI_ERROR_SCHEMAS = ("HTTPValidationError", "ValidationError")
_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def error_responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    """`responses=` for a route or app: each status is documented as an `ApiError` body."""
    return {status: {"model": ApiError, "description": HTTPStatus(status).phrase} for status in statuses}


def _error_body() -> dict[str, Any]:
    return {"application/json": {"schema": {"$ref": API_ERROR_REF}}}


def _use_api_error(schema: dict[str, Any]) -> None:
    schemas = schema.setdefault("components", {}).setdefault("schemas", {})
    if "ApiError" not in schemas:
        schemas["ApiError"] = ApiError.model_json_schema()
    for item in schema.get("paths", {}).values():
        for method, operation in item.items():
            if method not in _METHODS:
                continue
            responses = operation.setdefault("responses", {})
            for response in responses.values():
                content = response.get("content", {}).get("application/json")
                if content and str(content.get("schema", {}).get("$ref", "")).endswith(_FASTAPI_ERROR_SCHEMAS):
                    content["schema"] = {"$ref": API_ERROR_REF}
            if "requestBody" in operation and "413" not in responses:
                responses["413"] = {"description": HTTPStatus(413).phrase, "content": _error_body()}
    for name in _FASTAPI_ERROR_SCHEMAS:
        schemas.pop(name, None)


def install_openapi(app: FastAPI) -> None:
    generate = app.openapi

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            _use_api_error(generate())
        return app.openapi_schema or {}

    app.openapi = openapi  # type: ignore[method-assign]
