"""The nightly performance suite's contracts (issue #30).

The workflow, the budget file and the gated test must stay in step — the same cross-file
consistency rule test_k3s_manifests enforces for image digests, here for the perf harness:
a renamed budget key or an ungated perf test would surface only on the nightly run.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github" / "workflows" / "performance.yml"
BUDGET = REPO / "tests" / "performance" / "baselines" / "upload.json"
PERF_TEST = REPO / "tests" / "performance" / "test_upload_baseline.py"


def load_performance_test_module():
    spec = importlib.util.spec_from_file_location("rex_perf_upload_baseline", PERF_TEST)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_nightly_schedule_exists_and_the_run_stores_its_measurements() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    triggers = workflow[True] if True in workflow else workflow["on"]
    assert triggers["schedule"][0]["cron"] == "7 3 * * *", triggers["schedule"]
    assert "workflow_dispatch" in triggers
    steps = workflow["jobs"]["upload-baseline"]["steps"]
    artifact = next(step for step in steps if "upload-artifact" in str(step.get("uses", "")))
    assert artifact["with"]["path"] == "/tmp/rex-perf-upload.json"
    run = next(step for step in steps if "REX_PERF_TESTS" in str(step.get("env", {})))
    assert "tests/performance/" in run["run"]


def test_every_measured_key_has_a_committed_budget() -> None:
    """The budget file must name exactly the keys the perf test measures: a rename on one side
    would otherwise only fail on the nightly run (the LIC-IMAGE/k3s-digest class of breakage)."""
    module = load_performance_test_module()
    budget = json.loads(BUDGET.read_text(encoding="utf-8"))
    sizes = module.SIZES
    expected = {f"upload_{size}_{stat}_seconds" for size in sizes for stat in ("p50", "p95")}
    budgets = {key for key in budget if key.endswith("_under")}
    assert budgets == {f"{key}_under" for key in expected}, (budgets, expected)
    for key, value in budget.items():
        if key.endswith("_under"):
            assert isinstance(value, (int, float)) and value > 0, key


def test_the_perf_suite_never_runs_without_the_explicit_gate() -> None:
    module = load_performance_test_module()
    assert module.PERF_TESTS is False  # the import runs without REX_PERF_TESTS set
    marks = module.pytestmark if isinstance(module.pytestmark, list) else [module.pytestmark]
    assert "skipif" in [mark.name for mark in marks]
