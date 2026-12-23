"""`scripts/check_api_breaking.py`: the breaking-change policy for the public API (#86, docs/architecture/versioning.md).

A change that makes a request or response that worked stop working is breaking, and a breaking change needs a new
API major. Additive changes are fine, but any change to the contract moves the minor version. The checker compares
the document with the one on the base branch.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_api_breaking.py"
spec = importlib.util.spec_from_file_location("check_api_breaking", SCRIPT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules["check_api_breaking"] = mod
spec.loader.exec_module(mod)

Doc = dict[str, Any]


def obj(**props: Any) -> Doc:
    return {"type": "object", "additionalProperties": False, "required": sorted(props), "properties": props}


def ref(name: str) -> Doc:
    return {"$ref": f"#/components/schemas/{name}"}


def body(name: str) -> Doc:
    return {"content": {"application/json": {"schema": ref(name)}}}


BASE: Doc = {
    "openapi": "3.1.0",
    "info": {"title": "T", "version": "1.2.0"},
    "paths": {
        "/v1/things": {
            "get": {
                "parameters": [
                    {
                        "name": "limit",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "integer", "minimum": 1, "maximum": 100},
                    },
                    {
                        "name": "kind",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "string", "enum": ["a", "b"]},
                    },
                ],
                "responses": {"200": body("Page"), "404": {"description": "x"}},
            },
            "post": {
                "requestBody": {"required": True, **body("NewThing")},
                "responses": {"201": body("Thing")},
            },
        },
        "/v1/things/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
    },
    "components": {
        "schemas": {
            "Page": obj(items={"type": "array", "items": ref("Thing")}, next_cursor={"type": "string"}),
            "Thing": obj(
                id={"type": "string", "format": "uuid"},
                name={"type": "string", "maxLength": 50},
                state={"type": "string", "enum": ["open", "done"]},
            ),
            "NewThing": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name"],
                "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 50}, "note": {"type": "string"}},
            },
        }
    },
}

Change = Callable[[Doc], Any]


def schemas(d: Doc) -> Doc:
    return d["components"]["schemas"]  # type: ignore[no-any-return]


def get_op(d: Doc) -> Doc:
    return d["paths"]["/v1/things"]["get"]  # type: ignore[no-any-return]


def post_op(d: Doc) -> Doc:
    return d["paths"]["/v1/things"]["post"]  # type: ignore[no-any-return]


def add_required_owner(d: Doc) -> None:
    schemas(d)["NewThing"]["properties"]["owner"] = {"type": "string"}
    schemas(d)["NewThing"]["required"].append("owner")


def add_required_extra(d: Doc) -> None:
    schemas(d)["Thing"]["properties"]["extra"] = {"type": "string"}
    schemas(d)["Thing"]["required"].append("extra")


def body_optional_to_required(d: Doc) -> None:
    post_op(d)["requestBody"]["required"] = False


def edit(change: Change) -> Doc:
    doc = copy.deepcopy(BASE)
    change(doc)
    return doc


def found(doc: Doc) -> list[str]:
    return mod.breaking_changes(BASE, doc)  # type: ignore[no-any-return]


def test_an_identical_document_has_no_findings() -> None:
    assert found(copy.deepcopy(BASE)) == []


BREAKING: dict[str, Change] = {
    "path removed": lambda d: d["paths"].pop("/v1/things/{id}"),
    "operation removed": lambda d: d["paths"]["/v1/things"].pop("post"),
    "success response removed": lambda d: post_op(d)["responses"].pop("201"),
    "parameter removed": lambda d: get_op(d)["parameters"].pop(0),
    "new required parameter": lambda d: get_op(d)["parameters"].append(
        {"name": "owner", "in": "query", "required": True, "schema": {"type": "string"}}
    ),
    "optional parameter becomes required": lambda d: get_op(d)["parameters"][0].update(required=True),
    "parameter type changed": lambda d: get_op(d)["parameters"][0]["schema"].update(type="string"),
    "parameter maximum lowered": lambda d: get_op(d)["parameters"][0]["schema"].update(maximum=50),
    "request enum value removed": lambda d: get_op(d)["parameters"][1]["schema"].update(enum=["a"]),
    "request body removed": lambda d: post_op(d).pop("requestBody"),
    "required request property added": add_required_owner,
    "request property removed": lambda d: schemas(d)["NewThing"]["properties"].pop("note"),
    "request property type changed": lambda d: schemas(d)["NewThing"]["properties"]["name"].update(type="integer"),
    "request maxLength tightened": lambda d: schemas(d)["NewThing"]["properties"]["name"].update(maxLength=10),
    "request minLength tightened": lambda d: schemas(d)["NewThing"]["properties"]["name"].update(minLength=5),
    "response property removed": lambda d: schemas(d)["Thing"]["properties"].pop("name"),
    "response required dropped": lambda d: schemas(d)["Thing"]["required"].remove("name"),
    "response property type changed": lambda d: schemas(d)["Thing"]["properties"]["id"].update(type="integer"),
    "response format changed": lambda d: schemas(d)["Thing"]["properties"]["id"].update(format="date-time"),
    "response enum value added": lambda d: schemas(d)["Thing"]["properties"]["state"].update(
        enum=["open", "done", "gone"]
    ),
    "nested response property removed": lambda d: schemas(d)["Page"]["properties"].pop("next_cursor"),
}


@pytest.mark.parametrize("name", sorted(BREAKING))
def test_a_breaking_change_is_found(name: str) -> None:
    assert found(edit(BREAKING[name])), name


NON_BREAKING: dict[str, Change] = {
    "path added": lambda d: d["paths"].update({"/v1/other": {"get": {"responses": {"200": {"description": "ok"}}}}}),
    "operation added": lambda d: d["paths"]["/v1/things/{id}"].update(
        delete={"responses": {"204": {"description": "ok"}}}
    ),
    "optional parameter added": lambda d: get_op(d)["parameters"].append(
        {"name": "q", "in": "query", "required": False, "schema": {"type": "string"}}
    ),
    "optional request property added": lambda d: schemas(d)["NewThing"]["properties"].update(tag={"type": "string"}),
    "response property added": lambda d: schemas(d)["Thing"]["properties"].update(extra={"type": "string"}),
    "response added": lambda d: get_op(d)["responses"].update({"429": {"description": "slow down"}}),
    "error response removed": lambda d: get_op(d)["responses"].pop("404"),
    "request maxLength loosened": lambda d: schemas(d)["NewThing"]["properties"]["name"].update(maxLength=500),
    "request minLength loosened": lambda d: schemas(d)["NewThing"]["properties"]["name"].pop("minLength"),
    "request enum value added": lambda d: get_op(d)["parameters"][1]["schema"].update(enum=["a", "b", "c"]),
    "description changed": lambda d: schemas(d)["Thing"].update(description="Now documented."),
    "operation deprecated": lambda d: d["paths"]["/v1/things/{id}"]["get"].update(deprecated=True),
    "response required added": add_required_extra,
    "request body made optional": body_optional_to_required,
}


@pytest.mark.parametrize("name", sorted(NON_BREAKING))
def test_an_additive_change_is_allowed(name: str) -> None:
    assert found(edit(NON_BREAKING[name])) == [], name


def test_a_cyclic_schema_does_not_loop() -> None:
    doc = copy.deepcopy(BASE)
    schemas(doc)["Node"] = {"type": "object", "properties": {"child": ref("Node")}}
    doc["paths"]["/v1/things/{id}"]["get"]["responses"]["200"] = body("Node")
    assert mod.breaking_changes(doc, copy.deepcopy(doc)) == []


def run(old: Doc, new: Doc, tmp_path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    (tmp_path / "docs" / "api").mkdir(parents=True, exist_ok=True)
    (tmp_path / "docs" / "api" / "openapi.json").write_text(json.dumps(new), encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path), "--old", str(tmp_path / "old.json"), *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def bumped(doc: Doc, version: str) -> Doc:
    doc["info"]["version"] = version
    return doc


def test_a_breaking_change_fails_without_a_major_bump(tmp_path: Path) -> None:
    done = run(BASE, bumped(edit(BREAKING["response property removed"]), "1.3.0"), tmp_path)
    assert done.returncode == 1 and "API-BREAKING" in done.stdout + done.stderr


def test_a_breaking_change_passes_with_a_new_major(tmp_path: Path) -> None:
    done = run(BASE, bumped(edit(BREAKING["response property removed"]), "2.0.0"), tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr


def test_an_additive_change_passes_with_a_minor_bump_and_not_with_a_lower_version(tmp_path: Path) -> None:
    assert run(BASE, bumped(edit(NON_BREAKING["path added"]), "1.3.0"), tmp_path).returncode == 0
    down = run(BASE, bumped(edit(NON_BREAKING["path added"]), "1.1.0"), tmp_path)
    assert down.returncode == 1 and "API-VERSION" in down.stdout + down.stderr


def test_a_contract_change_without_any_version_bump_is_refused(tmp_path: Path) -> None:
    done = run(BASE, edit(NON_BREAKING["path added"]), tmp_path)
    assert done.returncode == 1 and "API-VERSION" in done.stdout + done.stderr


def test_an_unchanged_document_needs_no_bump(tmp_path: Path) -> None:
    assert run(BASE, copy.deepcopy(BASE), tmp_path).returncode == 0


def test_a_description_only_change_needs_no_bump(tmp_path: Path) -> None:
    assert run(BASE, edit(NON_BREAKING["description changed"]), tmp_path).returncode == 0


def test_a_missing_baseline_fails_instead_of_passing(tmp_path: Path) -> None:
    (tmp_path / "docs" / "api").mkdir(parents=True)
    (tmp_path / "docs" / "api" / "openapi.json").write_text(json.dumps(BASE), encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path), "--old", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 2


def test_the_first_publication_may_have_no_baseline(tmp_path: Path) -> None:
    (tmp_path / "docs" / "api").mkdir(parents=True)
    (tmp_path / "docs" / "api" / "openapi.json").write_text(json.dumps(BASE), encoding="utf-8")
    done = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--root",
            str(tmp_path),
            "--first-publication-ok",
            "--old",
            str(tmp_path / "none.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
