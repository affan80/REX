"""`scripts/gen_ts_sdk.py`: the TypeScript SDK's types and methods are generated from docs/api/openapi.json (#88).

Text from the document ends up in generated code, so names, paths and descriptions are validated or escaped: a
document can never inject code into the SDK.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "gen_ts_sdk.py"
spec = importlib.util.spec_from_file_location("gen_ts_sdk", SCRIPT)
assert spec and spec.loader
gen = importlib.util.module_from_spec(spec)
sys.modules["gen_ts_sdk"] = gen
spec.loader.exec_module(gen)


def doc(**extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "T", "version": "1.4.2"},
        "paths": {
            "/v1/projects/{project_id}/things": {
                "get": {
                    "operationId": "things_list",
                    "summary": "List things",
                    "parameters": [
                        {
                            "name": "project_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "format": "uuid"},
                        },
                        {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer"}},
                        {
                            "name": "cursor",
                            "in": "query",
                            "required": False,
                            "schema": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                        },
                    ],
                    "responses": {
                        "200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Thing"}}}}
                    },
                },
                "post": {
                    "operationId": "things_create",
                    "deprecated": True,
                    "parameters": [
                        {"name": "project_id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Thing"}}},
                    },
                    "responses": {"204": {"description": "done"}},
                },
            }
        },
        "components": {
            "schemas": {
                "Thing": {
                    "type": "object",
                    "description": "A thing.",
                    "required": ["id", "state"],
                    "properties": {
                        "id": {"type": "string"},
                        "state": {"type": "string", "enum": ["open", "done"]},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "size": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
                        "meta": {"type": "object", "additionalProperties": True},
                        "content-type": {"type": "string"},
                    },
                }
            }
        },
    }
    base.update(extra)
    return base


@pytest.mark.parametrize(
    ("schema", "expected"),
    [
        ({"type": "string"}, "string"),
        ({"type": "string", "format": "date-time"}, "string"),
        ({"type": "integer"}, "number"),
        ({"type": "number"}, "number"),
        ({"type": "boolean"}, "boolean"),
        ({"type": "null"}, "null"),
        ({"type": ["string", "null"]}, "string | null"),
        ({"type": "array", "items": {"type": "integer"}}, "number[]"),
        ({"type": "array", "items": {"anyOf": [{"type": "integer"}, {"type": "null"}]}}, "(number | null)[]"),
        ({"type": "string", "enum": ["a", 'b"c']}, '"a" | "b\\"c"'),
        ({"anyOf": [{"$ref": "#/components/schemas/Thing"}, {"type": "null"}]}, "Thing | null"),
        ({"type": "object", "additionalProperties": True}, "Record<string, unknown>"),
        ({}, "unknown"),
    ],
)
def test_schema_types(schema: dict[str, Any], expected: str) -> None:
    assert gen.ts_type(schema) == expected


def test_the_generated_module_has_the_version_types_and_methods() -> None:
    text = gen.render(doc())
    assert 'export const API_VERSION = "1.4.2";' in text
    assert "export interface Thing {" in text
    assert '  state: "open" | "done";' in text and "  tags?: string[];" in text
    assert '  "content-type"?: string;' in text
    assert (
        "  thingsList(path: { project_id: string }, query?: { limit?: number; cursor?: string | null }, options?: RequestOptions): Promise<Thing> {"
        in text
    )
    assert (
        "  thingsCreate(path: { project_id: string }, body: Thing, options?: RequestOptions): Promise<void> {" in text
    )
    assert "`/v1/projects/${encodeURIComponent(path.project_id)}/things`" in text
    assert "@deprecated" in text


def test_output_is_deterministic() -> None:
    assert gen.render(doc()) == gen.render(json.loads(json.dumps(doc())))


def test_a_description_cannot_close_the_comment_and_inject_code() -> None:
    hostile = doc()
    hostile["components"]["schemas"]["Thing"]["description"] = "x */ globalThis.pwned = 1; /*"
    text = gen.render(hostile)
    assert "x */" not in text  # the comment is never closed early
    assert "x *\\/ globalThis.pwned = 1; /*" in text  # the text survives, escaped, inside the comment


@pytest.mark.parametrize("operation_id", ["things-list; process.exit()", "constructor", "1abc", "", "a b", "__proto__"])
def test_unsafe_operation_ids_are_refused(operation_id: str) -> None:
    bad = doc()
    bad["paths"]["/v1/projects/{project_id}/things"]["get"]["operationId"] = operation_id
    with pytest.raises(gen.GenerationError):
        gen.render(bad)


@pytest.mark.parametrize("path", ["/v1/x/${process.exit()}", "/v1/x`", "/v1/x\\", "/v1/x/{a b}", "v1/no-slash"])
def test_unsafe_paths_are_refused(path: str) -> None:
    bad = doc()
    bad["paths"] = {path: bad["paths"]["/v1/projects/{project_id}/things"]}
    with pytest.raises(gen.GenerationError):
        gen.render(bad)


@pytest.mark.parametrize("name", ["Thing; export const x = 1", "1Thing", "constructor"])
def test_unsafe_schema_names_are_refused(name: str) -> None:
    bad = doc()
    bad["components"]["schemas"][name] = bad["components"]["schemas"].pop("Thing")
    with pytest.raises(gen.GenerationError):
        gen.render(bad)


def test_a_duplicate_method_name_is_refused() -> None:
    bad = doc()
    bad["paths"]["/v1/projects/{project_id}/things"]["post"]["operationId"] = "things_list"
    with pytest.raises(gen.GenerationError):
        gen.render(bad)


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_the_committed_sdk_is_current() -> None:
    done = run("--check")
    assert done.returncode == 0, done.stdout + done.stderr


def test_check_detects_a_stale_or_missing_file(tmp_path: Path) -> None:
    (tmp_path / "docs" / "api").mkdir(parents=True)
    (tmp_path / "docs" / "api" / "openapi.json").write_text(json.dumps(doc()), encoding="utf-8")
    assert run("--root", str(tmp_path), "--check").returncode == 1
    assert run("--root", str(tmp_path)).returncode == 0
    assert run("--root", str(tmp_path), "--check").returncode == 0
    target = tmp_path / "packages" / "typescript-sdk" / "src" / "generated" / "api.ts"
    target.write_text(target.read_text(encoding="utf-8") + "// hand edit\n", encoding="utf-8")
    stale = run("--root", str(tmp_path), "--check")
    assert stale.returncode == 1 and "SDK-STALE" in stale.stdout + stale.stderr
