"""Behaviour of scripts/gen_contracts.py, the contracts code generator (issue #41).

Each test copies the real schemas into a temp repository, runs the real generator
(datamodel-codegen for Python; json-schema-to-typescript for TypeScript when pnpm is
installed) and checks the files and exit codes.
"""

from __future__ import annotations

import filecmp
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "gen_contracts.py"
JSON2TS = REPO / "packages" / "contracts" / "node_modules" / ".bin" / "json2ts"
needs_node_tools = pytest.mark.skipif(
    not (JSON2TS.exists() and shutil.which("node")) and not os.environ.get("CI"),
    reason="Node tools are not installed; run `just setup` (CI requires them)",
)


def workspace(tmp_path: Path) -> Path:
    """A throwaway repo that holds a copy of the real schemas and the package manifest."""
    pkg = tmp_path / "packages" / "contracts"
    shutil.copytree(REPO / "packages" / "contracts" / "schemas", pkg / "schemas")
    shutil.copy(REPO / "packages" / "contracts" / "package.json", pkg / "package.json")
    shutil.copy(REPO / "packages" / "contracts" / "tsconfig.json", pkg / "tsconfig.json")
    return tmp_path


def gen(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args], capture_output=True, text=True, check=False
    )


def codes(result: subprocess.CompletedProcess[str]) -> set[str]:
    return {
        parts[1] for line in result.stdout.splitlines() if len(parts := line.split()) >= 2 and parts[0].endswith(":")
    }


def generated(root: Path) -> list[Path]:
    return sorted((root / "packages" / "contracts" / "src").rglob("*.py"))


# --- Python half ------------------------------------------------------------------------


def test_generates_one_model_module_per_schema_and_package_inits(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    result = gen(root, "--skip-typescript")
    assert result.returncode == 0, result.stdout + result.stderr
    src = root / "packages" / "contracts" / "src" / "rex_contracts"
    assert (src / "events" / "event_envelope.py").is_file()
    assert (src / "common" / "api_error.py").is_file()
    assert (src / "__init__.py").is_file() and (src / "events" / "__init__.py").is_file()
    assert "class EventEnvelope" in (src / "events" / "event_envelope.py").read_text(encoding="utf-8")
    assert "EventEnvelope" in (src / "__init__.py").read_text(encoding="utf-8")


def test_output_is_deterministic_and_has_no_timestamp(tmp_path: Path) -> None:
    first, second = workspace(tmp_path / "a"), workspace(tmp_path / "b")
    assert gen(first, "--skip-typescript").returncode == 0
    assert gen(second, "--skip-typescript").returncode == 0
    for a, b in zip(generated(first), generated(second), strict=True):
        assert filecmp.cmp(a, b, shallow=False), f"{a.name} differs between runs"
        assert "timestamp" not in a.read_text(encoding="utf-8").lower()


def test_the_committed_files_are_what_the_generator_writes() -> None:
    result = gen(REPO, "--check", "--skip-typescript")
    assert result.returncode == 0, result.stdout + result.stderr


def test_check_passes_right_after_generation(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    gen(root, "--skip-typescript")
    result = gen(root, "--check", "--skip-typescript")
    assert result.returncode == 0, result.stdout


def test_check_does_not_write_anything(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    result = gen(root, "--check", "--skip-typescript")
    assert result.returncode == 1
    assert not (root / "packages" / "contracts" / "src").exists()


def test_check_reports_a_hand_edited_file(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    gen(root, "--skip-typescript")
    target = root / "packages" / "contracts" / "src" / "rex_contracts" / "events" / "event_envelope.py"
    target.write_text(target.read_text(encoding="utf-8") + "\n# edited by hand\n", encoding="utf-8")
    result = gen(root, "--check", "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-STALE" in codes(result)
    assert "event_envelope.py" in result.stdout


def test_check_reports_a_missing_file(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    gen(root, "--skip-typescript")
    (root / "packages" / "contracts" / "src" / "rex_contracts" / "common" / "api_error.py").unlink()
    result = gen(root, "--check", "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-STALE" in codes(result)


def test_check_reports_a_schema_added_without_regenerating(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    gen(root, "--skip-typescript")
    schemas = root / "packages" / "contracts" / "schemas"
    (schemas / "common" / "ping.schema.json").write_text(
        '{"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "urn:rex:contracts:common:ping:v1",'
        ' "title": "Ping", "type": "object", "additionalProperties": false, "properties": {}}',
        encoding="utf-8",
    )
    result = gen(root, "--check", "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-STALE" in codes(result)


def test_check_reports_a_generated_file_with_no_schema(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    gen(root, "--skip-typescript")
    (root / "packages" / "contracts" / "schemas" / "common" / "api-error.schema.json").unlink()
    result = gen(root, "--check", "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-ORPHAN" in codes(result)


def test_generate_removes_the_orphan(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    gen(root, "--skip-typescript")
    (root / "packages" / "contracts" / "schemas" / "common" / "api-error.schema.json").unlink()
    assert gen(root, "--skip-typescript").returncode == 0
    assert not (root / "packages" / "contracts" / "src" / "rex_contracts" / "common" / "api_error.py").exists()


def test_invalid_schema_is_reported_and_nothing_is_written(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    (root / "packages" / "contracts" / "schemas" / "common" / "api-error.schema.json").write_text(
        '{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": 12}', encoding="utf-8"
    )
    result = gen(root, "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-SCHEMA" in codes(result)
    assert not (root / "packages" / "contracts" / "src").exists()
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("text", ["", "{not json", "[]"])
def test_unreadable_schema_is_a_finding_not_a_crash(tmp_path: Path, text: str) -> None:
    root = workspace(tmp_path)
    (root / "packages" / "contracts" / "schemas" / "common" / "api-error.schema.json").write_text(
        text, encoding="utf-8"
    )
    result = gen(root, "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-SCHEMA" in codes(result)
    assert "Traceback" not in result.stderr


def test_schema_whose_id_disagrees_with_its_path_is_reported(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    path = root / "packages" / "contracts" / "schemas" / "common" / "api-error.schema.json"
    path.write_text(
        path.read_text(encoding="utf-8").replace("common:api-error:v1", "common:other-name:v1"), encoding="utf-8"
    )
    result = gen(root, "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-SCHEMA" in codes(result)


def test_missing_schemas_directory_is_an_error(tmp_path: Path) -> None:
    result = gen(tmp_path, "--skip-typescript")
    assert result.returncode == 1
    assert "CONTRACTS-SCHEMA" in codes(result)


# --- TypeScript half ----------------------------------------------------------------------


@needs_node_tools
def test_typescript_types_are_generated_and_checked(tmp_path: Path) -> None:
    root = workspace(tmp_path)
    (root / "node_modules").symlink_to(REPO / "node_modules")
    (root / "packages" / "contracts" / "node_modules").symlink_to(REPO / "packages" / "contracts" / "node_modules")
    result = gen(root)
    assert result.returncode == 0, result.stdout + result.stderr
    src = root / "packages" / "contracts" / "src"
    assert "export interface EventEnvelope" in (src / "events" / "event-envelope.ts").read_text(encoding="utf-8")
    assert 'export * from "./events/event-envelope.js";' in (src / "index.ts").read_text(encoding="utf-8")
    assert gen(root, "--check").returncode == 0
    target = src / "events" / "event-envelope.ts"
    target.write_text(target.read_text(encoding="utf-8") + "\n// edited\n", encoding="utf-8")
    stale = gen(root, "--check")
    assert stale.returncode == 1
    assert "CONTRACTS-STALE" in codes(stale)


@needs_node_tools
def test_the_committed_typescript_types_are_what_the_generator_writes() -> None:
    result = gen(REPO, "--check")
    assert result.returncode == 0, result.stdout + result.stderr
