"""The published API document follows the conventions (#86): errors, pagination, versioning. Reads docs/api/openapi.json."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

DOC = json.loads((Path(__file__).resolve().parents[2] / "docs" / "api" / "openapi.json").read_text(encoding="utf-8"))
OPERATIONS = [
    (path, method, op)
    for path, item in DOC["paths"].items()
    for method, op in item.items()
    if method in {"get", "post", "put", "patch", "delete"}
]
ERROR = "#/components/schemas/ApiError"


def schema_of(response: dict[str, Any]) -> dict[str, Any]:
    return response["content"]["application/json"]["schema"]  # type: ignore[no-any-return]


def non_null(schema: dict[str, Any]) -> dict[str, Any]:
    """An optional parameter is `anyOf [<type>, null]`; its constraints sit on the non-null branch."""
    branches = [b for b in schema.get("anyOf", [schema]) if b.get("type") != "null"]
    return branches[0]


def test_the_document_is_one_major_version_of_the_api() -> None:
    assert re.fullmatch(r"1\.\d+\.\d+", DOC["info"]["version"]), DOC["info"]["version"]
    assert DOC["openapi"].startswith("3.")
    assert all(path.startswith("/v1/") for path in DOC["paths"])


@pytest.mark.parametrize(("path", "method", "op"), OPERATIONS, ids=[f"{m} {p}" for p, m, _ in OPERATIONS])
def test_every_operation_documents_the_error_contract(path: str, method: str, op: dict[str, Any]) -> None:
    errors = {status: schema_of(r) for status, r in op["responses"].items() if status[0] in "45"}
    assert {"403", "500", "504"} <= set(errors), (method, path)
    assert all(s == {"$ref": ERROR} for s in errors.values()), (method, path)


def test_no_default_fastapi_error_schemas_remain() -> None:
    assert not {"HTTPValidationError", "ValidationError"} & set(DOC["components"]["schemas"])


def test_every_list_endpoint_paginates_the_same_way() -> None:
    """A list response is `{items, next_cursor}` and takes `limit` and `cursor` with one definition everywhere."""
    seen = 0
    for path, method, op in OPERATIONS:
        ok = op["responses"].get("200")
        if method != "get" or ok is None:
            continue
        ref = schema_of(ok).get("$ref")
        if ref is None:
            continue
        model = DOC["components"]["schemas"][ref.rsplit("/", 1)[1]]
        if "items" not in model.get("properties", {}):
            continue
        seen += 1
        assert set(model["properties"]) == {"items", "next_cursor"}, (path, model["properties"])
        assert set(model["required"]) == {"items", "next_cursor"}, path
        params = {p["name"]: p for p in op.get("parameters", [])}
        assert {"limit", "cursor"} <= set(params), path
        assert (
            non_null(params["limit"]["schema"])["maximum"] == 100
            and non_null(params["limit"]["schema"])["minimum"] == 1
        )
        assert non_null(params["cursor"]["schema"])["maxLength"] == 512
    assert seen >= 1
