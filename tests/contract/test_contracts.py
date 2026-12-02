"""Contract tests for packages/contracts (issue #41).

The JSON Schemas in packages/contracts/schemas are the source of truth. These tests check that
every schema is well formed and follows the naming rules, that example payloads are accepted or
rejected as documented, and that the generated Python models agree with the schemas on every
example. When a contract changes, these tests (and the examples) change with it.
"""

from __future__ import annotations

import importlib
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import ValidationError

REPO = Path(__file__).resolve().parents[2]
PACKAGE = REPO / "packages" / "contracts"
SCHEMAS = sorted((PACKAGE / "schemas").rglob("*.schema.json"))
ID = re.compile(r"^urn:rex:contracts:(?P<group>[a-z][a-z0-9-]*):(?P<name>[a-z][a-z0-9-]*):v(?P<major>[1-9][0-9]*)$")


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def group_and_name(schema_path: Path) -> tuple[str, str]:
    return schema_path.parent.name, schema_path.name.removesuffix(".schema.json")


def validator(schema: dict) -> Draft202012Validator:
    return Draft202012Validator(schema, format_checker=FormatChecker())


def examples(kind: str) -> list[tuple[Path, Path]]:
    """(example, schema) pairs. An example's file name starts with its schema's name."""
    pairs = []
    for example in sorted((PACKAGE / "examples" / kind).rglob("*.json")):
        name = example.name.split(".")[0]
        schema = PACKAGE / "schemas" / example.parent.name / f"{name}.schema.json"
        pairs.append((example, schema))
    return pairs


def model_for(schema_path: Path) -> type:
    group, name = group_and_name(schema_path)
    module = importlib.import_module(f"rex_contracts.{group.replace('-', '_')}.{name.replace('-', '_')}")
    return getattr(module, load(schema_path)["title"])


def rel(path: Path) -> str:
    return str(path.relative_to(PACKAGE))


def test_the_package_has_schemas() -> None:
    assert SCHEMAS, "packages/contracts/schemas is the source of truth and must not be empty"


@pytest.mark.parametrize("schema_path", SCHEMAS, ids=rel)
class TestEverySchema:
    def test_is_valid_json_schema_2020_12(self, schema_path: Path) -> None:
        schema = load(schema_path)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        Draft202012Validator.check_schema(schema)

    def test_id_follows_the_naming_rule_and_matches_the_path(self, schema_path: Path) -> None:
        match = ID.match(load(schema_path)["$id"])
        assert match, "expected urn:rex:contracts:<group>:<name>:v<major>"
        assert (match["group"], match["name"]) == group_and_name(schema_path)

    def test_is_documented(self, schema_path: Path) -> None:
        schema = load(schema_path)
        assert re.fullmatch(r"[A-Z][A-Za-z0-9]*", schema["title"]), "title becomes the class and type name"
        assert schema["description"].strip()
        for field, spec in schema.get("properties", {}).items():
            assert spec.get("description", "").strip(), f"property {field} has no description"

    def test_is_a_closed_object(self, schema_path: Path) -> None:
        schema = load(schema_path)
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False, "unknown fields must be rejected, not silently kept"

    def test_has_valid_and_invalid_examples(self, schema_path: Path) -> None:
        assert any(schema == schema_path for _, schema in examples("valid"))
        assert sum(schema == schema_path for _, schema in examples("invalid")) >= 3


@pytest.mark.parametrize(
    ("example", "schema_path"), examples("valid"), ids=lambda p: rel(p) if isinstance(p, Path) else p
)
def test_valid_examples_are_accepted(example: Path, schema_path: Path) -> None:
    assert schema_path.exists(), f"{rel(example)} names no schema"
    errors = list(validator(load(schema_path)).iter_errors(load(example)))
    assert not errors, [e.message for e in errors]


@pytest.mark.parametrize(
    ("example", "schema_path"), examples("invalid"), ids=lambda p: rel(p) if isinstance(p, Path) else p
)
def test_invalid_examples_are_rejected(example: Path, schema_path: Path) -> None:
    assert schema_path.exists(), f"{rel(example)} names no schema"
    assert list(validator(load(schema_path)).iter_errors(load(example))), "an 'invalid' example passed the schema"


@pytest.mark.parametrize(
    ("example", "schema_path"),
    examples("valid") + examples("invalid"),
    ids=lambda p: rel(p) if isinstance(p, Path) else p,
)
def test_generated_python_model_agrees_with_the_schema(example: Path, schema_path: Path) -> None:
    """The contract: the JSON Schema and the Python model accept and reject exactly the same payloads."""
    payload = load(example)
    schema_accepts = not list(validator(load(schema_path)).iter_errors(payload))
    model = model_for(schema_path)
    try:
        model.model_validate(payload)
        model_accepts = True
    except ValidationError:
        model_accepts = False
    assert model_accepts == schema_accepts, f"schema accepts={schema_accepts}, model accepts={model_accepts}"


@pytest.mark.parametrize("schema_path", SCHEMAS, ids=rel)
def test_generated_python_model_has_the_schemas_fields(schema_path: Path) -> None:
    schema, model = load(schema_path), model_for(schema_path)
    assert set(model.model_fields) == set(schema["properties"])
    required = {name for name, field in model.model_fields.items() if field.is_required()}
    assert required == set(schema["required"])
