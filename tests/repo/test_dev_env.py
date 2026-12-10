"""Dev environment: pinned toolchain, doctor script, task runner, .env.example (issue #34).

`.tool-versions` is the single source of truth for tool versions. Other files that
tools read directly (.python-version, .node-version, package.json) must agree with it.
The doctor script is run as a subprocess against fake tools on a private PATH.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOCTOR = REPO / "scripts" / "check_toolchain.py"
TOOLS = ("python", "nodejs", "pnpm", "uv", "just", "golang")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def pins() -> dict[str, str]:
    found: dict[str, str] = {}
    for line in (REPO / ".tool-versions").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, version = line.split()
            found[name] = version
    return found


# --- the pins ----------------------------------------------------------------------


def test_every_tool_is_pinned_to_an_exact_version() -> None:
    assert set(pins()) == set(TOOLS)
    for tool, version in pins().items():
        assert VERSION.match(version), f"{tool} {version!r} is not an exact x.y.z version"


def test_files_that_tools_read_agree_with_tool_versions() -> None:
    p = pins()
    assert (REPO / ".python-version").read_text(encoding="utf-8").strip() == p["python"]
    assert (REPO / ".node-version").read_text(encoding="utf-8").strip() == p["nodejs"]
    package = json.loads((REPO / "package.json").read_text(encoding="utf-8"))
    assert package["packageManager"] == f"pnpm@{p['pnpm']}"
    assert package["engines"]["node"] == p["nodejs"]
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    major_minor = ".".join(p["python"].split(".")[:2])
    assert pyproject["project"]["requires-python"] == f"=={major_minor}.*"


def test_lockfiles_are_committed() -> None:
    tracked = subprocess.run(
        ["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert "uv.lock" in tracked
    assert "pnpm-lock.yaml" in tracked


def test_the_ci_setup_action_installs_the_pinned_just_version() -> None:
    import yaml

    action = yaml.safe_load((REPO / ".github" / "actions" / "setup" / "action.yml").read_text(encoding="utf-8"))
    just_steps = [s for s in action["runs"]["steps"] if str(s.get("uses", "")).startswith("extractions/setup-just@")]
    assert [s["with"]["just-version"] for s in just_steps] == [pins()["just"]]


# --- doctor script ------------------------------------------------------------------


def fake_tools(directory: Path, versions: dict[str, str | None]) -> Path:
    """Executables that print a version line; None means the tool is not installed."""
    directory.mkdir(parents=True, exist_ok=True)
    outputs = {
        "node": "v{v}",
        "pnpm": "{v}",
        "uv": "uv {v} (Homebrew 2026-01-01)",
        "just": "just {v}",
        "go": "go version go{v} linux/amd64",
    }
    for name, version in versions.items():
        if version is None:
            continue
        path = directory / name
        path.write_text(f"#!/bin/sh\necho '{outputs[name].format(v=version)}'\n", encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return directory


def run_doctor(bin_dir: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PATH": str(bin_dir)}
    return subprocess.run(
        [sys.executable, str(DOCTOR), "--root", str(REPO)], capture_output=True, text=True, env=env, check=False
    )


def codes(result: subprocess.CompletedProcess[str]) -> set[str]:
    return {
        parts[1] for line in result.stdout.splitlines() if len(parts := line.split()) >= 2 and parts[0].endswith(":")
    }


def pinned_versions() -> dict[str, str | None]:
    p = pins()
    return {"node": p["nodejs"], "pnpm": p["pnpm"], "uv": p["uv"], "just": p["just"], "go": p["golang"]}


def test_doctor_passes_when_every_tool_matches(tmp_path: Path) -> None:
    result = run_doctor(fake_tools(tmp_path, pinned_versions()))
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("tool", ["node", "pnpm", "uv", "just", "go"])
def test_doctor_reports_a_tool_with_the_wrong_version(tmp_path: Path, tool: str) -> None:
    versions = pinned_versions()
    versions[tool] = "0.0.1"
    result = run_doctor(fake_tools(tmp_path, versions))
    assert result.returncode == 1
    assert "TOOL-VERSION" in codes(result)
    assert tool in result.stdout


@pytest.mark.parametrize("tool", ["node", "pnpm", "uv", "just", "go"])
def test_doctor_reports_a_missing_tool(tmp_path: Path, tool: str) -> None:
    versions = pinned_versions()
    versions[tool] = None
    result = run_doctor(fake_tools(tmp_path, versions))
    assert result.returncode == 1
    assert "TOOL-MISSING" in codes(result)


def test_doctor_reports_every_problem_not_just_the_first(tmp_path: Path) -> None:
    result = run_doctor(
        fake_tools(tmp_path, {"node": "1.0.0", "pnpm": None, "uv": "2.0.0", "just": "3.0.0", "go": "4.0.0"})
    )
    assert result.returncode == 1
    assert len([line for line in result.stdout.splitlines() if "TOOL-" in line]) == 5


def test_doctor_tells_the_user_how_to_fix_a_problem(tmp_path: Path) -> None:
    versions = pinned_versions()
    versions["uv"] = None
    result = run_doctor(fake_tools(tmp_path, versions))
    assert "CONTRIBUTING.md" in result.stdout


def test_doctor_handles_a_tool_that_prints_nonsense(tmp_path: Path) -> None:
    bin_dir = fake_tools(tmp_path, pinned_versions())
    (bin_dir / "uv").write_text("#!/bin/sh\necho 'not a version'\n", encoding="utf-8")
    result = run_doctor(bin_dir)
    assert result.returncode == 1
    assert "TOOL-VERSION" in codes(result)
    assert "Traceback" not in result.stderr


def test_doctor_handles_a_tool_that_crashes(tmp_path: Path) -> None:
    bin_dir = fake_tools(tmp_path, pinned_versions())
    (bin_dir / "just").write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    result = run_doctor(bin_dir)
    assert result.returncode == 1
    assert "TOOL-VERSION" in codes(result)


def test_doctor_with_a_missing_pins_file_is_an_error_not_a_crash(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(DOCTOR), "--root", str(tmp_path)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 1
    assert "PINS-FILE" in codes(result)
    assert "Traceback" not in result.stderr


# --- task runner --------------------------------------------------------------------

JUST = shutil.which("just")
needs_just = pytest.mark.skipif(
    JUST is None and not os.environ.get("CI"), reason="just is not installed (CI requires it)"
)


def just(*args: str) -> subprocess.CompletedProcess[str]:
    assert JUST is not None, "just is required in CI"
    return subprocess.run([JUST, *args], cwd=REPO, capture_output=True, text=True, check=False)


@needs_just
def test_task_runner_has_the_shared_recipes() -> None:
    result = just("--summary")
    assert result.returncode == 0, result.stderr
    assert {
        "doctor",
        "setup",
        "lint",
        "typecheck",
        "test",
        "guards",
        "contracts",
        "contracts-check",
        "dev-env",
        "up",
        "down",
        "reset",
    } <= set(result.stdout.split())


@needs_just
@pytest.mark.parametrize(
    "recipe",
    [
        "setup",
        "format",
        "lint",
        "lint-py",
        "lint-ts",
        "typecheck",
        "typecheck-py",
        "typecheck-ts",
        "test",
        "test-py",
        "test-ts",
        "guards",
        "contracts",
        "contracts-check",
        "dev-env",
        "up",
        "down",
        "reset",
    ],
)
def test_every_recipe_expands_without_running(recipe: str) -> None:
    result = just("--dry-run", recipe)
    assert result.returncode == 0, result.stderr


@needs_just
def test_setup_checks_tools_then_installs_from_the_lockfiles() -> None:
    plan = just("--dry-run", "setup").stderr
    assert (
        plan.index("check_toolchain.py") < plan.index("uv sync --locked") < plan.index("pnpm install --frozen-lockfile")
    )


@needs_just
def test_up_down_and_reset_drive_the_dev_stack_script() -> None:
    assert "scripts/dev_stack.py up" in just("--dry-run", "up").stderr
    assert "scripts/dev_stack.py down" in just("--dry-run", "down").stderr
    assert "--volumes" in just("--dry-run", "reset").stderr
    assert "scripts/dev_stack.py env" in just("--dry-run", "dev-env").stderr


# --- .env.example --------------------------------------------------------------------


def test_env_example_holds_names_only() -> None:
    text = (REPO / ".env.example").read_text(encoding="utf-8")
    entries = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    assert entries, ".env.example should list the variable names the project reads"
    for line in entries:
        assert re.fullmatch(r"[A-Z][A-Z0-9_]*=", line), (
            f"{line!r}: a name with an empty value only; real values go in .env"
        )


def test_env_example_is_tracked_and_real_env_files_are_not() -> None:
    tracked = subprocess.run(
        ["git", "-C", str(REPO), "ls-files"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert ".env.example" in tracked
    assert not [f for f in tracked if re.fullmatch(r"(.*/)?\.env(\..+)?", f) and not f.endswith(".env.example")]


@needs_just
def test_python_lint_checks_formatting_and_test_reports_coverage() -> None:
    assert "ruff format --check" in just("--dry-run", "lint-py").stderr
    assert "--cov" in just("--dry-run", "test-py").stderr
    assert "coverage.xml" in just("--dry-run", "test-py").stderr
