"""The `CI passed` aggregate job must fail closed (issue #19).

Branch protection will require this one job. It must fail when any job failed or was cancelled, and also
when change detection produced nothing: that is what happened when `ci_changes.py` crashed, every language
job was skipped, and the gate still reported success. The step's script is extracted from ci.yml and run
for real with bash.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]


def gate_step() -> dict:
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    return workflow["jobs"]["ci-ok"]["steps"][0]


def run_gate(results: str, detected: str) -> subprocess.CompletedProcess[str]:
    step = gate_step()
    env = {"PATH": "/usr/bin:/bin", "RESULTS": results, "CHANGES_DETECTED": detected}
    # GitHub runs `run:` steps as `bash -e {0}`.
    return subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True, check=False)


def test_the_gate_step_is_wired_to_both_inputs() -> None:
    env = gate_step()["env"]
    assert "needs.*.result" in env["RESULTS"]
    assert "needs.changes.outputs.all" in env["CHANGES_DETECTED"]


@pytest.mark.parametrize(
    "results", ["success success success success", "success success skipped skipped", "success skipped"]
)
def test_passes_when_every_job_succeeded_or_was_skipped(results: str) -> None:
    assert run_gate(results, "false").returncode == 0
    assert run_gate(results, "true").returncode == 0


@pytest.mark.parametrize("bad", ["failure", "cancelled", "timed_out", "something-new"])
def test_fails_when_a_job_did_not_succeed(bad: str) -> None:
    result = run_gate(f"success {bad} skipped", "false")
    assert result.returncode == 1
    assert bad in result.stdout


@pytest.mark.parametrize("detected", ["", " "])
def test_fails_when_change_detection_produced_nothing(detected: str) -> None:
    result = run_gate("success success skipped skipped", detected)
    assert result.returncode == 1
    assert "change detection" in result.stdout.lower()
