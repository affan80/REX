"""Red/green tests for scripts/ci_changes.py (issue #18): which parts of the monorepo a change touches.

The script maps changed file paths to outputs that CI jobs use as path filters. When in doubt it
runs everything: an unknown path, an unreadable diff or a manual run all mean ``all=true``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "ci_changes.py"
ZERO = "0" * 40


def outputs(result: subprocess.CompletedProcess[str]) -> dict[str, str]:
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def from_files(files: list[str]) -> dict[str, str]:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--files-from-stdin"],
        input="\n".join(files),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return outputs(result)


def flags(files: list[str]) -> dict[str, bool]:
    got = from_files(files)
    return {k: got[k] == "true" for k in ("all", "python", "typescript", "infrastructure", "docs", "stack")}


def areas(files: list[str]) -> list[str]:
    return json.loads(from_files(files)["areas"])


@pytest.mark.parametrize(
    ("files", "python", "typescript"),
    [
        (["services/api/src/rex_api/main.py"], True, False),
        (["workers/analysis/src/x.py"], True, False),
        # A package's languages come from its manifests (pyproject.toml, package.json). These three are still
        # empty placeholders with neither, so a change to them runs both languages (#134).
        (["packages/python-sdk/src/x.py"], True, True),
        (["packages/shared-config/src/x.py"], True, False),
        (["packages/contracts/schemas/a.schema.json"], True, True),
        # A real TypeScript-only package now (#88): its generated code is checked in `just guards`, which always runs.
        (["packages/typescript-sdk/src/index.ts"], False, True),
        (["packages/cli/src/x.py"], True, True),
        (["apps/web/src/page.tsx"], False, True),
        (["database/migrations/001_init.sql"], True, False),
        (["tests/security/test_logging.py"], True, False),
        (["tests/contract/test_contracts.py"], True, False),
        (["tests/integration/test_x.py"], True, False),
        (["tests/end-to-end/x.spec.ts"], True, True),
    ],
)
def test_a_change_runs_only_the_languages_it_touches(files: list[str], python: bool, typescript: bool) -> None:
    got = flags(files)
    assert got["python"] is python and got["typescript"] is typescript
    assert got["all"] is False


def test_documentation_only_changes_run_neither_language() -> None:
    for files in (
        ["docs/adr/0004-x.md"],
        ["README.md"],
        ["CONTRIBUTING.md"],
        ["docs/architecture/overview.md", "CLAUDE.md"],
    ):
        got = flags(files)
        assert got["docs"] is True
        assert got["python"] is False and got["typescript"] is False and got["all"] is False


def test_infrastructure_changes_are_flagged() -> None:
    got = flags(["infrastructure/compose/compose.yaml"])
    assert got["infrastructure"] is True and got["all"] is False


@pytest.mark.parametrize(
    "path",
    [
        "justfile",
        "pyproject.toml",
        "uv.lock",
        "package.json",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        ".tool-versions",
        ".python-version",
        ".node-version",
        ".github/workflows/ci.yml",
        ".github/actions/setup/action.yml",
        ".claude/settings.json",
        "scripts/check_docs.py",
        "tests/repo/test_x.py",
        ".gitignore",
        "LICENSE",
    ],
)
def test_changes_that_affect_everything_run_everything(path: str) -> None:
    got = flags([path])
    assert got["all"] is True and got["python"] is True and got["typescript"] is True


@pytest.mark.parametrize("path", ["brand-new-folder/x", "x", "../outside", "/etc/passwd", "a/../../b"])
def test_unknown_or_suspicious_paths_run_everything(path: str) -> None:
    assert flags([path])["all"] is True


def test_nothing_changed_runs_nothing() -> None:
    got = flags([])
    assert not any(got.values())
    assert areas([]) == []


def test_areas_name_the_app_service_worker_or_package() -> None:
    changed = [
        "services/api/a.py",
        "services/api/b.py",
        "packages/contracts/x.json",
        "workers/analysis/a.py",
        "apps/web/p.tsx",
        "docs/a.md",
    ]
    assert areas(changed) == ["apps/web", "packages/contracts", "services/api", "workers/analysis"]


def test_paths_are_normalised() -> None:
    assert areas(["./services/api/a.py", "services//api/b.py"]) == ["services/api"]


def test_output_is_key_value_lines_safe_for_github_output() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--files-from-stdin"],
        input="services/api/a.py\n",
        capture_output=True,
        text=True,
        check=False,
    )
    lines = result.stdout.splitlines()
    assert all(line.count("=") >= 1 and line.split("=", 1)[0].isidentifier() for line in lines)
    assert {line.split("=", 1)[0] for line in lines} == {
        "all",
        "python",
        "typescript",
        "infrastructure",
        "docs",
        "stack",
        "areas",
    }


# --- reading the change from git ---------------------------------------------------------------


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "t@example.test")
    git(tmp_path, "config", "user.name", "t")
    (tmp_path / "README.md").write_text("x", encoding="utf-8")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "one")
    return tmp_path


def commit(repo: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")


def from_git(repo: Path, *args: str) -> dict[str, str]:
    result = subprocess.run([sys.executable, str(SCRIPT), *args], cwd=repo, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    return outputs(result)


def test_reads_the_changed_files_between_two_commits(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, {"services/api/a.py": "x", "docs/a.md": "y"})
    got = from_git(repo, "--base", base, "--head", "HEAD", "--event", "pull_request")
    assert got["python"] == "true" and got["typescript"] == "false" and got["docs"] == "true" and got["all"] == "false"
    assert json.loads(got["areas"]) == ["services/api"]


def test_filenames_with_odd_characters_do_not_break_the_output(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, {"services/api/we ird\nname.py": "x"})
    got = from_git(repo, "--base", base, "--head", "HEAD", "--event", "pull_request")
    assert got["python"] == "true"
    assert "\n" not in got["areas"]


@pytest.mark.parametrize("event", ["workflow_dispatch", "schedule", "merge_group", "something_new"])
def test_manual_scheduled_and_unknown_events_run_everything(repo: Path, event: str) -> None:
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, {"docs/a.md": "y"})
    assert from_git(repo, "--base", base, "--head", "HEAD", "--event", event)["all"] == "true"


@pytest.mark.parametrize("base", [ZERO, "", "deadbeef" * 5, "not-a-commit"])
def test_a_missing_or_unreadable_base_runs_everything(repo: Path, base: str) -> None:
    commit(repo, {"docs/a.md": "y"})
    got = from_git(repo, "--base", base, "--head", "HEAD", "--event", "push")
    assert got["all"] == "true" and got["python"] == "true" and got["typescript"] == "true"


def test_a_missing_head_runs_everything(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    got = from_git(repo, "--base", base, "--head", "f" * 40, "--event", "pull_request")
    assert got["all"] == "true"


def test_running_outside_a_git_repository_runs_everything(tmp_path: Path) -> None:
    got = from_git(tmp_path, "--base", "a" * 40, "--head", "b" * 40, "--event", "pull_request")
    assert got["all"] == "true"


# --- the services the Python tests may need (issue #19) --------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "services/api/src/rex_api/main.py",
        "workers/analysis/src/x.py",
        # Python packages (the migration runner, the service kit) have database tests too (#134).
        "packages/shared-config/src/x.py",
        "packages/contracts/schemas/a.schema.json",
        "database/migrations/001_init.sql",
        "infrastructure/compose/compose.yaml",
        "infrastructure/compose/otel/config.yaml",
        "tests/integration/test_compose_stack.py",
        "scripts/dev_stack.py",
        "justfile",
        ".github/workflows/ci.yml",
    ],
)
def test_changes_that_can_touch_the_database_or_cache_start_the_dev_stack(path: str) -> None:
    assert flags([path])["stack"] is True


@pytest.mark.parametrize(
    "path",
    [
        "docs/adr/0004-x.md",
        "README.md",
        "apps/web/src/page.tsx",
        "tests/security/test_logging.py",
        "infrastructure/k3s/x.yaml",
    ],
)
def test_other_changes_do_not_start_the_dev_stack(path: str) -> None:
    assert flags([path])["stack"] is False


def test_an_unreadable_change_starts_the_dev_stack_too() -> None:
    assert flags(["brand-new-folder/x"])["stack"] is True
