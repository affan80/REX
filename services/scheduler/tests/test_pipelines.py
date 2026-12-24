"""Declarative, versioned pipelines (issue #76, TDD).

Pipelines are data: a schema version, a trigger format and stages. The loader is the
only way definitions enter the scheduler, and it rejects anything that is not exactly
schema version 1 with known kinds and tools.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from rex_scheduler.pipelines import (
    ANY_FORMAT,
    PIPELINE_SCHEMA_VERSION,
    PipelineError,
    load_pipelines,
    pipeline_for,
    validate_definition,
)
from rex_scheduler.runner import SANDBOX_ARGV

WORKER_KINDS = frozenset({"analysis", "dynamic", "reverse-engineering", "validation"})
# The registry the runner dispatches from (issue #268), plus tools that only the
# generic validator tests use (gdb/lldb are not shipped in the analysis image).
KNOWN_TOOLS = frozenset(SANDBOX_ARGV) | {"gdb", "lldb"}


def valid_payload(**overrides: object) -> dict:
    payload: dict = {
        "version": PIPELINE_SCHEMA_VERSION,
        "name": "sample",
        "trigger": "pe",
        "stages": [{"kind": "analysis", "tool": "rex-identify"}],
    }
    payload.update(overrides)
    return payload


def test_schema_version_is_pinned() -> None:
    assert PIPELINE_SCHEMA_VERSION == 1
    assert ANY_FORMAT == "any"


def test_valid_definition_round_trips() -> None:
    definition = validate_definition(valid_payload(), worker_kinds=WORKER_KINDS, known_tools=KNOWN_TOOLS)
    assert definition.name == "sample"
    assert definition.trigger == "pe"
    assert definition.stages[0].tool == "rex-identify"
    assert definition.stages[0].requires_format is None


@pytest.mark.parametrize(
    "override",
    [
        {"version": 2},
        {"version": "1"},
        {"name": ""},
        {"trigger": ""},
        {"stages": []},
        {"stages": [{"kind": "mining", "tool": "rex-identify"}]},
        {"stages": [{"kind": "analysis", "tool": "not-a-tool"}]},
        {"stages": [{"kind": "analysis", "tool": ""}]},
        {"stages": [{"kind": "analysis", "tool": "rex-identify", "requires_format": ""}]},
        {"stages": ["identify"]},
    ],
)
def test_invalid_definitions_are_rejected(override: dict) -> None:
    with pytest.raises(PipelineError):
        validate_definition(valid_payload(**override), worker_kinds=WORKER_KINDS, known_tools=KNOWN_TOOLS)


def test_loader_reads_the_shipped_defaults(tmp_path: Path) -> None:
    shipped = Path(__file__).resolve().parents[1] / "pipelines"
    definitions = load_pipelines(shipped, worker_kinds=WORKER_KINDS, known_tools=KNOWN_TOOLS)
    names = {d.name for d in definitions}
    assert {"identify", "archive", "binary"} <= names
    identify = next(d for d in definitions if d.name == "identify")
    assert identify.trigger == ANY_FORMAT


def test_loader_rejects_duplicate_names(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text(json.dumps(valid_payload(name="dup")), encoding="utf-8")
    (tmp_path / "b.json").write_text(json.dumps(valid_payload(name="dup")), encoding="utf-8")
    with pytest.raises(PipelineError, match="unique"):
        load_pipelines(tmp_path, worker_kinds=WORKER_KINDS, known_tools=KNOWN_TOOLS)


def test_loader_rejects_bad_json(tmp_path: Path) -> None:
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(PipelineError, match="not valid JSON"):
        load_pipelines(tmp_path, worker_kinds=WORKER_KINDS, known_tools=KNOWN_TOOLS)


def test_loader_rejects_empty_and_garbage_files(tmp_path: Path) -> None:
    (tmp_path / "empty.json").write_text("[]", encoding="utf-8")
    with pytest.raises(PipelineError, match="JSON object"):
        load_pipelines(tmp_path, worker_kinds=WORKER_KINDS, known_tools=KNOWN_TOOLS)


def test_pipeline_for_prefers_the_specific_trigger() -> None:
    from rex_scheduler.pipelines import PipelineDefinition, PipelineStage

    any_pipeline = PipelineDefinition(
        version=1, name="identify", trigger=ANY_FORMAT, stages=(PipelineStage("analysis", "rex-identify"),)
    )
    pe_pipeline = PipelineDefinition(
        version=1, name="binary", trigger="pe", stages=(PipelineStage("analysis", "radare2"),)
    )
    assert pipeline_for((any_pipeline, pe_pipeline), "pe").name == "binary"
    assert pipeline_for((any_pipeline, pe_pipeline), "gzip").name == "identify"


def test_pipeline_for_without_fallback_raises() -> None:
    from rex_scheduler.pipelines import PipelineDefinition, PipelineStage

    only_pe = PipelineDefinition(version=1, name="binary", trigger="pe", stages=(PipelineStage("analysis", "radare2"),))
    with pytest.raises(PipelineError, match="no pipeline matches"):
        pipeline_for((only_pe,), "gzip")
