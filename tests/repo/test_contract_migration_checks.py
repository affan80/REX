"""Regression test for contract and migration checks in CI (issue #28).

Verifies that the guards recipe and CI workflow include all required contract
and migration checks:
- Migration lint (check_migrations.py)
- Contract drift (gen_contracts.py --check)
- OpenAPI drift (gen_openapi.py --check)
- API breaking changes (check_api_breaking.py)
- TypeScript SDK drift (gen_ts_sdk.py --check)

Also verifies the Python SDK version matches the API version (like the CLI
version check in #89 condition 8).
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
JUSTFILE = REPO / "justfile"
CI = REPO / ".github" / "workflows" / "ci.yml"

REQUIRED_CHECKS = [
    "check_migrations.py",
    "gen_contracts.py --check",
    "gen_openapi.py --check",
    "check_api_breaking.py",
    "gen_ts_sdk.py --check",
]


def test_guards_recipe_includes_all_contract_and_migration_checks() -> None:
    """The guards recipe runs every contract and migration check (issue #28)."""
    text = JUSTFILE.read_text(encoding="utf-8")
    # Extract the guards recipe
    guards_match = re.search(r"^guards:\n((?:    .*\n)+)", text, re.MULTILINE)
    assert guards_match, "guards recipe not found in justfile"
    guards_text = guards_match.group(1)
    for check in REQUIRED_CHECKS:
        assert check in guards_text, f"guards recipe must run {check}"


def test_ci_guards_job_runs_just_guards() -> None:
    """The CI guards job runs `just guards` which includes all checks (issue #28)."""
    ci = yaml.safe_load(CI.read_text(encoding="utf-8"))
    guards_job = ci["jobs"].get("guards", {})
    steps = guards_job.get("steps", [])
    run_commands = [s.get("run", "") for s in steps if "run" in s]
    assert any("just guards" in cmd for cmd in run_commands), "CI guards job must run `just guards`"


def test_python_sdk_version_matches_api_version() -> None:
    """The Python SDK's major version matches the API major version (issue #28, like #89 condition 8)."""
    sdk_init = (REPO / "packages" / "python-sdk" / "src" / "rex_sdk" / "version.py").read_text(encoding="utf-8")
    openapi = (REPO / "docs" / "api" / "openapi.json").read_text(encoding="utf-8")

    # Extract SDK version
    sdk_match = re.search(r'SDK_VERSION\s*=\s*"(\d+)\.', sdk_init)
    assert sdk_match, "SDK_VERSION not found in version.py"
    sdk_major = int(sdk_match.group(1))

    # Extract API version
    import json

    api_info = json.loads(openapi).get("info", {})
    api_version = api_info.get("version", "0.0.0")
    api_major = int(api_version.split(".")[0])

    assert sdk_major == api_major, f"Python SDK major ({sdk_major}) does not match API major ({api_major})"
