"""The OpenAPI document tells the truth about errors: every error response is the `ApiError` contract (#86)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel
from rex_service_kit import create_app, error_responses

API_ERROR = "#/components/schemas/ApiError"


class Body(BaseModel):
    name: str


def document() -> dict[str, Any]:
    app = create_app("t", "1.0.0")

    @app.get("/things/{thing_id}", responses=error_responses(404))
    async def read(thing_id: int) -> dict[str, int]:
        return {"id": thing_id}

    @app.post("/things")
    async def make(body: Body) -> Body:
        return body

    @app.get("/plain")
    async def plain() -> dict[str, str]:
        return {}

    return app.openapi()


def ref(doc: dict[str, Any], path: str, method: str, status: str) -> str:
    return str(doc["paths"][path][method]["responses"][status]["content"]["application/json"]["schema"]["$ref"])


def test_every_operation_documents_the_always_possible_errors() -> None:
    doc = document()
    for path, method in (("/things/{thing_id}", "get"), ("/things", "post"), ("/plain", "get")):
        for status in ("403", "500", "504"):
            assert ref(doc, path, method, status) == API_ERROR, (path, status)


def test_declared_errors_use_the_contract() -> None:
    assert ref(document(), "/things/{thing_id}", "get", "404") == API_ERROR


def test_validation_errors_are_the_contract_not_fastapis_default() -> None:
    doc = document()
    assert ref(doc, "/things", "post", "422") == API_ERROR
    assert ref(doc, "/things/{thing_id}", "get", "422") == API_ERROR
    assert "HTTPValidationError" not in doc["components"]["schemas"]
    assert "ValidationError" not in doc["components"]["schemas"]


def test_an_operation_with_a_body_documents_413() -> None:
    doc = document()
    assert ref(doc, "/things", "post", "413") == API_ERROR
    assert "413" not in doc["paths"]["/plain"]["get"]["responses"]


def test_the_error_schema_is_the_contracts_schema() -> None:
    schema = document()["components"]["schemas"]["ApiError"]
    assert schema["required"] == ["code", "message"] and schema["additionalProperties"] is False


def test_operation_ids_are_tag_and_route_name_so_sdk_methods_read_well() -> None:
    from fastapi import APIRouter

    app = create_app("t", "1.0.0")
    router = APIRouter(tags=["things"])

    @router.get("/things", name="list")
    async def list_things() -> list[int]:
        return []

    @app.get("/plain", name="plain")
    async def plain() -> dict[str, str]:
        return {}

    app.include_router(router)
    paths = app.openapi()["paths"]
    assert paths["/things"]["get"]["operationId"] == "things_list"
    assert paths["/plain"]["get"]["operationId"] == "plain"
