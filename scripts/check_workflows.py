#!/usr/bin/env python3
"""GitHub Actions workflow policy checker for REX (issue #18, hard rule 14).

Checks every `.github/workflows/*.yml` and `.yaml` file, and every composite action under
`.github/actions/`, against REX's CI supply-chain rules:

  WF-FILES        there is at least one workflow
  WF-YAML         a workflow file is unreadable, not YAML, or not a mapping
  WF-PERMISSIONS  top-level `permissions: {}`; every job lists its own, read-only, permissions.
                  `security-events: write` is allowed for SARIF upload to GitHub code scanning
                  (issue #25): it only posts alerts, does not modify code, and fork pull requests
                  get a read-only token so the upload step is skipped automatically
  WF-PIN          every `uses:` is pinned to a full 40-character commit SHA (local `./` actions and
                  `docker://` images pinned by sha256 digest are allowed)
  WF-CONCURRENCY  a top-level concurrency group that cancels superseded runs
  WF-TRIGGER      no `pull_request_target` and no `workflow_run`: they run with secrets or write
                  access in the context of untrusted pull requests
  WF-SECRETS      no secrets except the read-only default token (fork pull requests get no secrets)
  WF-CHECKOUT     `actions/checkout` sets `persist-credentials: false`
  WF-INJECTION    no untrusted `${{ ... }}` expression inside a `run:` script; pass it through `env:`
  WF-PIPEFAIL     a `run:` script that pipes must set `shell: bash` or `set -o pipefail`: without it a failing
                  command before the pipe is hidden by the one after it
  WF-TIMEOUT      every job sets `timeout-minutes`

Output: '<path>: <CODE> <detail>' per finding; exit 1 if any, else 0.
Run: uv run python scripts/check_workflows.py [--root DIR]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
DOCKER_DIGEST = re.compile(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}$")
SECRET_REF = re.compile(r"\bsecrets\s*(?:\.\s*([A-Za-z0-9_-]+)|\[)")
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
# Contexts an outsider can write to: a PR title, a branch name, a comment, a commit message...
UNTRUSTED = re.compile(r"\bgithub\.(?:event\.|head_ref\b|ref_name\b|ref\b)|\bgithub\.event\b", re.IGNORECASE)
READ_ONLY = {"read", "none"}
# Write permissions that are allowed for specific, reviewed use cases (issues #25, #27).
# `security-events: write` is required by `github/codeql-action/upload-sarif` to post SARIF
# results to the repository Security tab. It only uploads alerts — it does not modify code
# or grant access. Fork pull requests get a read-only token, so the upload step is skipped
# automatically; the permission is safe in the workflow YAML.
# `id-token: write` is required by cosign keyless signing (issue #27): it mints an OIDC
# token that cosign uses to prove the build's identity to Sigstore's public-good Fulcio CA.
# No long-lived key is stored; fork pull requests cannot trigger signing (the step only runs
# on push to dev/main). `packages: write` is required to push images to GitHub Container
# Registry; it only affects the ghcr.io namespace, not repository code.
ALLOWED_WRITES = {"security-events", "id-token", "packages"}
EXPRESSION_OR_OR = re.compile(r"\$\{\{.*?\}\}|\|\|", re.DOTALL)


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, path: str, code: str, detail: str) -> None:
        self.lines.append(f"{path}: {code} {detail}")


def strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def triggers(data: dict) -> set[str]:
    on = data.get("on", data.get(True))  # YAML 1.1 reads the key `on` as the boolean true
    if isinstance(on, dict):
        return {str(k) for k in on}
    if isinstance(on, list):
        return {str(k) for k in on}
    return {str(on)} if on else set()


def check_uses(rel: str, uses: object, report: Report) -> None:
    if not isinstance(uses, str):
        report(rel, "WF-PIN", "uses must be a string")
        return
    if uses.startswith("./") or DOCKER_DIGEST.match(uses):
        return
    if uses.startswith("docker://"):
        report(rel, "WF-PIN", f"{uses} must be pinned by a sha256 digest")
        return
    name, _, ref = uses.partition("@")
    if not ref or not FULL_SHA.match(ref):
        report(rel, "WF-PIN", f"{name} must be pinned to a full 40-character commit SHA, found '{ref or 'no ref'}'")


def step_lists(data: dict) -> list[tuple[str, dict]]:
    """(where, step) for every step of every job, and of a composite action."""
    found: list[tuple[str, dict]] = []
    jobs = data.get("jobs")
    for name, job in jobs.items() if isinstance(jobs, dict) else []:
        for step in job.get("steps", []) if isinstance(job, dict) and isinstance(job.get("steps"), list) else []:
            if isinstance(step, dict):
                found.append((f"job {name}", step))
    runs = data.get("runs")
    if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
        found += [("composite action", s) for s in runs["steps"] if isinstance(s, dict)]
    return found


def check_common(rel: str, data: dict, report: Report) -> None:
    jobs = data.get("jobs")
    for job in jobs.values() if isinstance(jobs, dict) else []:
        if isinstance(job, dict) and "uses" in job:
            check_uses(rel, job["uses"], report)
    for where, step in step_lists(data):
        if "uses" in step:
            check_uses(rel, step["uses"], report)
            if str(step["uses"]).startswith("actions/checkout@"):
                with_ = step.get("with")
                if not isinstance(with_, dict) or with_.get("persist-credentials") is not False:
                    report(rel, "WF-CHECKOUT", f"{where}: actions/checkout needs `persist-credentials: false`")


def check_workflow(rel: str, data: dict, report: Report) -> None:
    check_common(rel, data, report)
    banned = triggers(data) & {"pull_request_target", "workflow_run"}
    for trigger in sorted(banned):
        report(
            rel,
            "WF-TRIGGER",
            f"{trigger} is not allowed: it runs with elevated rights next to untrusted pull request code",
        )

    if data.get("permissions") != {}:
        report(rel, "WF-PERMISSIONS", "top-level `permissions: {}` is required; grant rights per job")
    concurrency = data.get("concurrency")
    if (
        not isinstance(concurrency, dict)
        or not concurrency.get("group")
        or concurrency.get("cancel-in-progress") in (None, False, "", "false")
    ):
        report(
            rel,
            "WF-CONCURRENCY",
            "needs `concurrency` with a `group` and `cancel-in-progress` that can cancel superseded runs",
        )

    jobs = data.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        report(rel, "WF-YAML", "no jobs")
        return
    for name, job in jobs.items():
        if not isinstance(job, dict):
            report(rel, "WF-YAML", f"job {name} is not a mapping")
            continue
        permissions = job.get("permissions")
        if not isinstance(permissions, dict):
            report(rel, "WF-PERMISSIONS", f"job {name} must list its own `permissions` (use `{{}}` for none)")
        else:
            for scope, level in permissions.items():
                if level in READ_ONLY:
                    continue
                if scope in ALLOWED_WRITES and level == "write":
                    continue
                # A release needs contents:write only to create the GitHub Release. Keep
                # that permission confined to the single, reviewed release job.
                if (
                    rel == ".github/workflows/release.yml"
                    and name == "release"
                    and scope == "contents"
                    and level == "write"
                ):
                    continue
                report(
                    rel,
                    "WF-PERMISSIONS",
                    f"job {name}: {scope}: {level} is more than read; this baseline grants no write rights",
                )
        if "uses" not in job and not isinstance(job.get("timeout-minutes"), int):
            report(rel, "WF-TIMEOUT", f"job {name} needs `timeout-minutes`")
        if "secrets" in job:
            report(rel, "WF-SECRETS", f"job {name} passes secrets to another workflow")

    for text in strings(data):
        for match in SECRET_REF.finditer(text):
            if match.group(1) != "GITHUB_TOKEN":
                report(
                    rel,
                    "WF-SECRETS",
                    "a secret other than GITHUB_TOKEN is referenced; fork pull requests must not need any",
                )
                break
    for where, step in step_lists(data):
        scripts = [step["run"]] if isinstance(step.get("run"), str) else []
        if str(step.get("uses", "")).startswith("actions/github-script@") and isinstance(step.get("with"), dict):
            scripts += [v for v in [step["with"].get("script")] if isinstance(v, str)]
        run_script = step.get("run")
        if (
            isinstance(run_script, str)
            and not str(step.get("shell", "")).startswith("bash")
            and "pipefail" not in run_script
        ):
            code_lines = [line for line in run_script.splitlines() if not line.lstrip().startswith("#")]
            if "|" in EXPRESSION_OR_OR.sub("", "\n".join(code_lines)):
                report(rel, "WF-PIPEFAIL", f"{where}: a script that pipes needs `shell: bash` or `set -o pipefail`")
        for script in scripts:
            for expression in EXPRESSION.findall(script):
                if UNTRUSTED.search(expression):
                    report(
                        rel,
                        "WF-INJECTION",
                        f"{where}: `${{{{{expression.strip()}}}}}` inside a script; pass it through `env:` and read a shell variable",
                    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX GitHub Actions workflow policy checker")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    root = parser.parse_args(argv).root.resolve()
    report = Report()

    workflows_dir = root / ".github" / "workflows"
    workflows = sorted([*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")]) if workflows_dir.is_dir() else []
    actions = sorted(
        [*(root / ".github" / "actions").rglob("action.yml"), *(root / ".github" / "actions").rglob("action.yaml")]
    )
    if not workflows:
        report(".github/workflows", "WF-FILES", "no workflow files found")

    for path, is_workflow in [(p, True) for p in workflows] + [(p, False) for p in actions]:
        rel = path.relative_to(root).as_posix()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            report(rel, "WF-YAML", f"unreadable or not YAML ({type(exc).__name__})")
            continue
        if not isinstance(data, dict):
            report(rel, "WF-YAML", "must be a YAML mapping")
            continue
        if is_workflow:
            check_workflow(rel, data, report)
        else:
            check_common(rel, data, report)

    if report.lines:
        print("\n".join(report.lines))
        return 1
    print(f"workflows OK: {len(workflows)} workflows, {len(actions)} local actions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
