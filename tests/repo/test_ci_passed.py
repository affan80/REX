"""`CI passed` is the one required check on dev; a skipped guard must fail it, never pass it (issue #135).

`scripts/ci_passed.py` decides the check from the result of every job it waits for (GitHub's `needs` context,
passed as JSON). These tests run the real script on the shapes GitHub sends, and check that the workflow and the
script agree on which jobs exist and which of them may be skipped. They replace tests/repo/test_ci_gate.py, which
tested the earlier shell version of the gate (issue #19); its fail-closed cases are kept here.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "ci_passed.py"
SPEC = importlib.util.spec_from_file_location("rex_ci_passed", SCRIPT)
assert SPEC and SPEC.loader
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)

GUARDS = ["changes", "guards", "pr-policy", "secrets", "dependencies"]
EVENTS = ["pull_request", "push", "workflow_dispatch"]


def needs(results: dict[str, str | None] | None = None, **areas: str) -> dict:
    """A `needs` context as GitHub reports it: every job succeeded, Python changed, TypeScript did not."""
    outputs = {
        "all": "false",
        "python": "true",
        "typescript": "false",
        "docs": "false",
        "stack": "true",
        "areas": "[]",
        **areas,
    }
    context = {
        job: {"result": "success", "outputs": {}}
        for job in [*GUARDS, "dependency-review", "pr-title", "python", "integration"]
    }
    # TypeScript-gated jobs are skipped when the change touches no TypeScript (the outputs above).
    context["typescript"] = {"result": "skipped", "outputs": {}}
    context["web-e2e"] = {"result": "skipped", "outputs": {}}
    context["changes"]["outputs"] = outputs
    for job, result in (results or {}).items():
        if result is None:
            del context[job]
        else:
            context.setdefault(job, {"outputs": {}})["result"] = result
    return context


def codes(problems: list) -> list[tuple[str, str]]:
    return [(job, code) for job, code, _ in problems]


# --- decisions -------------------------------------------------------------------------------------


@pytest.mark.parametrize("event", EVENTS)
def test_every_job_passing_or_skipped_where_allowed_passes(event: str) -> None:
    assert ci.problems(needs(), event) == []


@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize("guard", GUARDS)
def test_a_skipped_guard_is_a_failure(guard: str, event: str) -> None:
    assert (guard, "CI-SKIPPED") in codes(ci.problems(needs({guard: "skipped"}), event))


@pytest.mark.parametrize("result", ["failure", "cancelled"])
@pytest.mark.parametrize("job", [*GUARDS, "dependency-review", "python", "typescript"])
def test_a_failed_or_cancelled_job_fails(job: str, result: str) -> None:
    assert (job, "CI-FAILED") in codes(ci.problems(needs({job: result}), "pull_request"))


@pytest.mark.parametrize("job", ["dependency-review", "pr-title"])
def test_pull_request_only_jobs_may_be_skipped_only_outside_pull_requests(job: str) -> None:
    skipped = needs({job: "skipped"})
    assert ci.problems(skipped, "push") == []
    assert ci.problems(skipped, "workflow_dispatch") == []
    assert codes(ci.problems(skipped, "pull_request")) == [(job, "CI-SKIPPED")]


def test_a_quality_gate_may_be_skipped_only_when_its_area_did_not_change() -> None:
    assert codes(ci.problems(needs({"python": "skipped"}), "push")) == [("python", "CI-SKIPPED")]
    assert ci.problems(needs({"python": "skipped"}, python="false"), "push") == []
    assert codes(ci.problems(needs(typescript="true"), "push")) == [
        ("typescript", "CI-SKIPPED"),
        ("web-e2e", "CI-SKIPPED"),
    ]
    assert ci.problems(needs({"typescript": "skipped", "web-e2e": "skipped"}, typescript="false"), "push") == []
    assert codes(ci.problems(needs({"integration": "skipped"}), "push")) == [("integration", "CI-SKIPPED")]
    assert ci.problems(needs({"integration": "skipped"}, stack="false"), "push") == []


def test_a_skip_is_allowed_only_on_an_explicit_false_from_change_detection() -> None:
    context = needs({"typescript": "skipped", "web-e2e": "skipped"})
    del context["changes"]["outputs"]["typescript"]
    assert codes(ci.problems(context, "push")) == [("typescript", "CI-SKIPPED"), ("web-e2e", "CI-SKIPPED")]
    context = needs({"integration": "skipped"})
    del context["changes"]["outputs"]["stack"]
    assert codes(ci.problems(context, "push")) == [("integration", "CI-SKIPPED")]


@pytest.mark.parametrize(
    "job", [*GUARDS, "dependency-review", "python", "typescript", "integration", "web-e2e"]
)
def test_a_job_missing_from_the_list_fails(job: str) -> None:
    assert (job, "CI-NEEDS") in codes(ci.problems(needs({job: None}), "pull_request"))


def test_change_detection_without_a_result_fails() -> None:
    assert ("changes", "CI-CHANGES") in codes(ci.problems(needs(all=" "), "pull_request"))
    context = needs()
    context["changes"]["outputs"] = {}
    assert ("changes", "CI-CHANGES") in codes(ci.problems(context, "pull_request"))


def test_a_new_job_must_succeed_until_the_script_says_it_may_be_skipped() -> None:
    assert ci.problems(needs({"new-job": "success"}), "push") == []
    assert codes(ci.problems(needs({"new-job": "skipped"}), "push")) == [("new-job", "CI-SKIPPED")]


def test_the_issue_19_crash_fails_the_gate() -> None:
    # ci_changes.py crashed: change detection failed with no outputs, so every area job was skipped.
    context = needs({"changes": "failure", "guards": "skipped", "python": "skipped", "typescript": "skipped"})
    context["changes"]["outputs"] = {}
    found = codes(ci.problems(context, "pull_request"))
    assert ("changes", "CI-FAILED") in found
    assert ("changes", "CI-CHANGES") in found
    assert {("guards", "CI-SKIPPED"), ("python", "CI-SKIPPED"), ("typescript", "CI-SKIPPED")} <= set(found)


@pytest.mark.parametrize("result", ["neutral", "timed_out", "something-new", "", None, 3])
def test_an_unreadable_result_fails(result: object) -> None:
    context = needs()
    context["guards"]["result"] = result
    assert ("guards", "CI-NEEDS") in codes(ci.problems(context, "push"))


def test_a_job_entry_that_is_not_an_object_fails() -> None:
    context = needs()
    context["guards"] = "success"
    assert ("guards", "CI-NEEDS") in codes(ci.problems(context, "push"))


# --- command line ------------------------------------------------------------------------------------


def run(env: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        env={"PATH": os.environ["PATH"], **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_cli_passes_and_prints_every_result() -> None:
    result = run({"NEEDS": json.dumps(needs()), "EVENT_NAME": "pull_request"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "guards=success" in result.stdout
    assert "typescript=skipped" in result.stdout


def test_cli_fails_on_a_skipped_guard() -> None:
    result = run({"NEEDS": json.dumps(needs({"guards": "skipped"})), "EVENT_NAME": "push"})
    assert result.returncode == 1
    assert "guards: CI-SKIPPED" in result.stdout


@pytest.mark.parametrize(
    "env",
    [
        {"EVENT_NAME": "push"},
        {"NEEDS": "not json", "EVENT_NAME": "push"},
        {"NEEDS": "[]", "EVENT_NAME": "push"},
        {"NEEDS": "{}", "EVENT_NAME": ""},
    ],
)
def test_cli_unreadable_input_fails(env: dict[str, str]) -> None:
    result = run(env)
    assert result.returncode == 2
    assert "CI-NEEDS" in result.stdout


# --- the workflow and the script agree ---------------------------------------------------------------


def jobs() -> dict:
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    return workflow["jobs"]


def test_ci_passed_keeps_the_name_the_dev_ruleset_requires() -> None:
    assert jobs()["ci-ok"]["name"] == "CI passed"


def test_ci_passed_waits_for_every_other_job() -> None:
    all_jobs = jobs()
    assert set(all_jobs["ci-ok"]["needs"]) == set(all_jobs) - {"ci-ok"}
    assert set(ci.REQUIRED) == set(all_jobs) - {"ci-ok"}


def test_ci_passed_runs_the_script_on_the_needs_context_whatever_happened() -> None:
    job = jobs()["ci-ok"]
    assert job["if"] == "always()"
    step = next(s for s in job["steps"] if "ci_passed.py" in s.get("run", ""))
    assert step["run"].strip() == "python3 scripts/ci_passed.py"
    assert step["env"] == {"NEEDS": "${{ toJSON(needs) }}", "EVENT_NAME": "${{ github.event_name }}"}


def test_the_script_allows_a_skip_exactly_where_the_workflow_can_skip() -> None:
    all_jobs = jobs()
    for job in ci.ALWAYS:
        assert "if" not in all_jobs[job], f"{job} is a guard and must not be conditional"
    for job in ci.PULL_REQUEST_ONLY:
        assert all_jobs[job]["if"] == "github.event_name == 'pull_request'"
    for job, area in ci.AREA_GATED.items():
        assert all_jobs[job]["if"] == f"needs.changes.outputs.{area} == 'true'"
