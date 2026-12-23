"""Declarative, versioned analysis pipelines (issue #76).

A pipeline says which jobs an artifact gets, based on what its bytes were identified
as (#51) — as data, not code. Every definition file is JSON with a schema version, so
pipelines are auditable and change-controlled like everything else in REX:

```json
{
  "version": 1,
  "name": "binary",
  "trigger": "pe",
  "stages": [
    {"kind": "analysis", "tool": "rex-identify"},
    {"kind": "analysis", "tool": "radare2", "requires_format": "pe"}
  ]
}
```

- `trigger` is an identified format ("pe", "zip", ...) or `"any"` (the fallback when no
  more specific pipeline matches);
- `stages[].kind` is a worker kind (the #54 set: analysis, dynamic, reverse-engineering,
  validation);
- `stages[].tool` names the sandbox job command (e.g. `rex-identify`, `rex-extract`, or
  an adapter tool from the #60 registry);
- `stages[].requires_format` optionally restricts a stage to artifacts identified as that
  format.

The scheduler (#76) turns a pipeline into permitted job dispatches; the pipeline itself
never sees a permit or a key.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

PIPELINE_SCHEMA_VERSION = 1
ANY_FORMAT = "any"


class PipelineError(Exception):
    """Raised when a pipeline definition is invalid."""


@dataclass(frozen=True)
class PipelineStage:
    """One stage of a pipeline: one sandbox job kind and its tool."""

    kind: str
    tool: str
    requires_format: str | None = None


@dataclass(frozen=True)
class PipelineDefinition:
    """A versioned pipeline: which stages run for which identified format."""

    version: int
    name: str
    trigger: str
    stages: tuple[PipelineStage, ...]


def validate_definition(
    payload: dict, *, worker_kinds: frozenset[str], known_tools: frozenset[str]
) -> PipelineDefinition:
    """Validate one pipeline definition payload against schema version 1."""
    version = payload.get("version")
    if version != PIPELINE_SCHEMA_VERSION:
        raise PipelineError(f"pipeline schema version {version!r} is not supported (want {PIPELINE_SCHEMA_VERSION})")
    name = payload.get("name")
    if not isinstance(name, str) or not name:
        raise PipelineError("the pipeline needs a non-empty 'name'")
    trigger = payload.get("trigger")
    if not isinstance(trigger, str) or not trigger:
        raise PipelineError(f"pipeline {name!r} needs a non-empty 'trigger'")
    stages_payload = payload.get("stages")
    if not isinstance(stages_payload, list) or not stages_payload:
        raise PipelineError(f"pipeline {name!r} needs a non-empty 'stages' list")
    stages: list[PipelineStage] = []
    for stage in stages_payload:
        if not isinstance(stage, dict):
            raise PipelineError(f"pipeline {name!r} has a non-object stage")
        kind = stage.get("kind")
        tool = stage.get("tool")
        requires = stage.get("requires_format")
        if kind not in worker_kinds:
            raise PipelineError(f"pipeline {name!r} has unknown worker kind {kind!r}")
        if not isinstance(tool, str) or not tool:
            raise PipelineError(f"pipeline {name!r} stage {kind!r} needs a non-empty 'tool'")
        if known_tools and tool not in known_tools:
            raise PipelineError(f"pipeline {name!r} stage {kind!r} uses unknown tool {tool!r}")
        if requires is not None and (not isinstance(requires, str) or not requires):
            raise PipelineError(f"pipeline {name!r} stage {kind!r} has an empty 'requires_format'")
        stages.append(PipelineStage(kind=kind, tool=tool, requires_format=requires))
    return PipelineDefinition(version=version, name=name, trigger=trigger, stages=tuple(stages))


def load_pipelines(
    directory: Path,
    *,
    worker_kinds: frozenset[str],
    known_tools: frozenset[str] = frozenset(),
) -> tuple[PipelineDefinition, ...]:
    """Load and validate every ``*.json`` pipeline definition in ``directory``."""
    definitions: list[PipelineDefinition] = []
    if directory.is_dir():
        for path in sorted(directory.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise PipelineError(f"{path.name}: not valid JSON: {exc}") from exc
            if not isinstance(payload, dict):
                raise PipelineError(f"{path.name}: the definition must be a JSON object")
            try:
                definitions.append(validate_definition(payload, worker_kinds=worker_kinds, known_tools=known_tools))
            except PipelineError as exc:
                raise PipelineError(f"{path.name}: {exc}") from exc
    names = [d.name for d in definitions]
    if len(names) != len(set(names)):
        raise PipelineError("pipeline names must be unique")
    return tuple(definitions)


def pipeline_for(definitions: tuple[PipelineDefinition, ...], identified_format: str) -> PipelineDefinition:
    """The most specific pipeline for an identified format, falling back to ``any``."""
    for definition in definitions:
        if definition.trigger == identified_format:
            return definition
    for definition in definitions:
        if definition.trigger == ANY_FORMAT:
            return definition
    raise PipelineError(f"no pipeline matches {identified_format!r} and no 'any' fallback exists")
