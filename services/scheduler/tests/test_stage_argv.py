"""The stage-argv contract (issue #268).

The assessment found the shipped ``binary.json`` dispatching ``radare2``/``frida``
while the runner's argv table knew neither — the whole slice crashed mid-flight on
``ValueError: no sandbox argv for tool 'radare2'``. The contract now:

- every pipeline stage's tool must resolve to a sandbox argv **at load time**
  (``validate_pipelines``); the runner refuses to start otherwise, and
- the shipped pipelines may only dispatch tools the shipped analysis image
  actually installs (the pipeline-to-image contract is pinned by a repo test).

TDD: these tests were written against the drifted tree first and failed;
the fix (registry + startup validation + a runnable binary.json) makes them pass.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from rex_scheduler.pipelines import (
    ANY_FORMAT,
    PipelineDefinition,
    PipelineError,
    PipelineStage,
    load_pipelines,
)
from rex_scheduler.runner import SANDBOX_ARGV, validate_pipelines

REPO = Path(__file__).resolve().parents[3]
SHIPPED = REPO / "services" / "scheduler" / "pipelines"
WORKER_KINDS = frozenset({"analysis", "dynamic", "reverse-engineering", "validation"})


def _shipped() -> tuple[PipelineDefinition, ...]:
    """Load the shipped pipeline set against the runner's own argv registry."""
    return load_pipelines(SHIPPED, worker_kinds=WORKER_KINDS, known_tools=frozenset(SANDBOX_ARGV))


def _definition(stages: tuple[PipelineStage, ...], name: str = "x", trigger: str = ANY_FORMAT) -> PipelineDefinition:
    return PipelineDefinition(version=1, name=name, trigger=trigger, stages=stages)


def test_shipped_pipelines_load_against_the_argv_registry() -> None:
    """The shipped set loads with the runner's registry as the known-tools gate."""
    pipelines = _shipped()  # a drifted stage raises PipelineError here
    assert pipelines, "the shipped pipeline directory must not be empty"


def test_shipped_pipeline_stages_resolve_a_sandbox_argv() -> None:
    """Every shipped stage's tool maps to a concrete sandbox argv."""
    from rex_scheduler.runner import _stage_argv

    for definition in _shipped():
        for stage in definition.stages:
            argv = _stage_argv(stage.tool)
            assert argv and argv[0] == stage.tool, f"{definition.name}:{stage.tool} must dispatch its own binary"


def test_validate_pipelines_accepts_the_shipped_set() -> None:
    validate_pipelines(_shipped())  # must not raise


def test_validate_pipelines_names_every_unmapped_tool() -> None:
    drifted = (
        _definition((PipelineStage(kind="analysis", tool="radare2"),), name="re"),
        _definition((PipelineStage(kind="dynamic", tool="frida"),), name="hook"),
    )
    with pytest.raises(PipelineError) as excinfo:
        validate_pipelines(drifted)
    message = str(excinfo.value)
    assert "radare2" in message and "frida" in message, "every unmapped tool is named, not just the first"


def test_validate_pipelines_accepts_registry_tools() -> None:
    registry_stages = tuple(PipelineStage(kind="analysis", tool=tool) for tool in sorted(SANDBOX_ARGV))
    validate_pipelines((_definition(registry_stages),))  # must not raise
