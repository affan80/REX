"""The TypeScript quality gate (#20): every TypeScript package can be linted, type-checked, tested and built,
and the linter really fails on bad code.

CI's "TypeScript quality gate" job runs `just lint-ts`, `just typecheck-ts`, `just build-ts` and `just test-ts`,
which run each package's `lint`, `typecheck`, `build` and `test` scripts. A package without one of them would
silently skip that check, so this test makes a missing script a failure. Lint is oxlint (ADR-0005):
typescript-eslint does not support the pinned TypeScript 7.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
MEMBERS = sorted(p.parent for group in ("apps", "packages") for p in (REPO / group).glob("*/package.json"))
# A package may skip `test` only with a reason here.
NO_TESTS = {"packages/contracts": "generated types only; the schemas and models are tested in tests/contract"}
OXLINT = REPO / "packages" / "typescript-sdk" / "node_modules" / ".bin" / "oxlint"


def scripts(member: Path) -> dict[str, str]:
    return json.loads((member / "package.json").read_text(encoding="utf-8")).get("scripts", {})  # type: ignore[no-any-return]


def name(member: Path) -> str:
    return member.relative_to(REPO).as_posix()


def test_there_is_something_to_check() -> None:
    assert "packages/typescript-sdk" in [name(m) for m in MEMBERS]


@pytest.mark.parametrize("member", MEMBERS, ids=name)
def test_every_package_lints_with_the_shared_config_and_fails_on_warnings(member: Path) -> None:
    lint = scripts(member).get("lint", "")
    assert lint.startswith("oxlint ") and "-c ../../.oxlintrc.json" in lint and "--deny-warnings" in lint, lint


@pytest.mark.parametrize("member", MEMBERS, ids=name)
def test_every_package_type_checks(member: Path) -> None:
    assert scripts(member).get("typecheck") == "tsc --noEmit"


@pytest.mark.parametrize("member", MEMBERS, ids=name)
def test_every_package_has_tests_or_a_stated_reason(member: Path) -> None:
    assert "test" in scripts(member) or name(member) in NO_TESTS, name(member)


@pytest.mark.parametrize("member", MEMBERS, ids=name)
def test_a_next_app_builds_in_the_gate(member: Path) -> None:
    """For the web app (#91): a package that uses Next.js must build with `next build`, run by `just build-ts`."""
    manifest = json.loads((member / "package.json").read_text(encoding="utf-8"))
    if "next" in {**manifest.get("dependencies", {}), **manifest.get("devDependencies", {})}:
        assert scripts(member).get("build") == "next build"


def test_the_exemptions_name_real_packages() -> None:
    assert set(NO_TESTS) <= {name(m) for m in MEMBERS}


def test_the_ci_workflow_runs_build_ts() -> None:
    """The CI TypeScript quality gate runs `just build-ts` (issue #20)."""
    import yaml

    ci = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    ts_job = ci["jobs"]["typescript"]
    steps = ts_job.get("steps", [])
    run_commands = [s.get("run", "") for s in steps if "run" in s]
    assert any("build-ts" in cmd for cmd in run_commands), "CI TypeScript quality gate must run `just build-ts`"


@pytest.mark.skipif(not OXLINT.exists() and os.environ.get("REX_FAIL_ON_SKIP") != "1", reason="run `just setup` first")
def test_the_linter_fails_on_bad_code_and_passes_good_code(tmp_path: Path) -> None:
    bad = tmp_path / "bad.ts"
    bad.write_text(
        "export function f(x: number): number {\n  debugger;\n  if (x == NaN) return 1;\n  return x;\n}\n",
        encoding="utf-8",
    )
    good = tmp_path / "good.ts"
    good.write_text("export function f(x: number): number {\n  return Number.isNaN(x) ? 1 : x;\n}\n", encoding="utf-8")
    config = str(REPO / ".oxlintrc.json")

    def lint(path: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(OXLINT), "-c", config, "--deny-warnings", str(path)], capture_output=True, text=True, check=False
        )

    assert lint(bad).returncode != 0
    done = lint(good)
    assert done.returncode == 0, done.stdout + done.stderr
