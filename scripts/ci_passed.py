#!/usr/bin/env python3
"""Decide the `CI passed` check from the results of the jobs it waits for (issue #135). Standard library only.

`CI passed` is the one required status check on `dev` (the `dev` ruleset). It waits for every other job in
.github/workflows/ci.yml. GitHub gives each job's result (success, failure, cancelled or skipped) and outputs in
the `needs` context, which the workflow passes here as JSON. A job counts only if it succeeded, or if it was
skipped where skipping is expected:

  - the guards (change detection, repository guards, pull request policy, secret scanning, dependency
    vulnerabilities) must always succeed: a skipped guard is a failure, never a pass;
  - dependency review runs only on pull requests, so it may be skipped on a push or a manual run;
  - a quality gate (Python, TypeScript) may be skipped only when change detection says its area did not change.

  CI-FAILED   a job failed or was cancelled
  CI-SKIPPED  a job was skipped where it must run
  CI-CHANGES  change detection gave no result, so no area job could have run
  CI-NEEDS    a job the check must wait for is missing, or a result cannot be read

A job added to the workflow must succeed until it is listed here; tests/repo/test_ci_passed.py keeps the workflow
and this list in step. This script is on the owner-approval list of scripts/check_pr_policy.py.
Exit codes: 0 passed, 1 a job did not pass, 2 the results cannot be read.
Run (CI): NEEDS='<toJSON(needs)>' EVENT_NAME=<event> python3 scripts/ci_passed.py
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

ALWAYS = ("changes", "guards", "pr-policy", "secrets", "dependencies")
PULL_REQUEST_ONLY = ("dependency-review", "pr-title")
AREA_GATED = {
    "python": "python",
    "typescript": "typescript",
    "integration": "stack",
    "web-e2e": "typescript",
}  # job -> the change-detection output that runs it
REQUIRED = (*ALWAYS, *PULL_REQUEST_ONLY, *AREA_GATED)

Problem = tuple[str, str, str]  # (job, code, detail)


def show(text: str) -> str:
    return text if text.isprintable() else text.encode("unicode_escape").decode("ascii")


def result_of(info: object) -> str | None:
    result = info.get("result") if isinstance(info, dict) else None
    return result if result in {"success", "failure", "cancelled", "skipped"} else None


def skip_is_expected(job: str, event: str, outputs: dict[str, Any]) -> bool:
    if job in PULL_REQUEST_ONLY:
        return event != "pull_request"
    if job in AREA_GATED:
        return outputs.get(AREA_GATED[job]) == "false"
    return False


def why_it_must_run(job: str) -> str:
    if job in ALWAYS:
        return "was skipped, but it is a guard and must always run: a skipped guard is a failure"
    if job in PULL_REQUEST_ONLY:
        return "was skipped on a pull request, where it must run"
    if job in AREA_GATED:
        return f"was skipped, but change detection did not say the {AREA_GATED[job]} area is unchanged"
    return "was skipped, and it is not listed in scripts/ci_passed.py as a job that may be skipped"


def problems(needs: dict[str, Any], event: str) -> list[Problem]:
    found: list[Problem] = []
    for job in REQUIRED:
        if job not in needs:
            found.append((job, "CI-NEEDS", "is not among the jobs `CI passed` waits for (`needs` in ci.yml)"))
    changes = needs.get("changes")
    outputs = changes.get("outputs") if isinstance(changes, dict) else None
    outputs = outputs if isinstance(outputs, dict) else {}
    if not str(outputs.get("all") or "").strip():
        found.append(("changes", "CI-CHANGES", "change detection gave no result, so no area job could have run"))
    for job in sorted(needs):
        result = result_of(needs[job])
        if result == "success":
            continue
        if result in {"failure", "cancelled"}:
            found.append((show(job), "CI-FAILED", f"ended as {result}"))
        elif result == "skipped":
            if not skip_is_expected(job, event, outputs):
                found.append((show(job), "CI-SKIPPED", why_it_must_run(job)))
        else:
            found.append((show(job), "CI-NEEDS", "has no readable result"))
    return found


def main() -> int:
    event = os.environ.get("EVENT_NAME", "")
    try:  # json.loads("") raises ValueError, so a missing NEEDS lands in the same branch
        needs = json.loads(os.environ.get("NEEDS", ""))
    except ValueError:
        needs = None
    if not isinstance(needs, dict) or not event:
        print("CI-NEEDS cannot read the job results: NEEDS must be the `needs` context as JSON, EVENT_NAME the event")
        return 2
    print("results: " + " ".join(f"{show(job)}={result_of(needs[job]) or '?'}" for job in sorted(needs)))
    found = problems(needs, event)
    if found:
        print("\n".join(f"{job}: {code} {detail}" for job, code, detail in found))
        return 1
    print(f"CI passed: {len(needs)} jobs checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
