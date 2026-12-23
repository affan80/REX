"""Red/green tests for scripts/check_dependabot.py (issue #22).

Dependabot must watch every dependency ecosystem that is actually present in the repository. The checker works
out what is present from the files (lockfiles, manifests, compose files, workflows) and compares. Each case builds
a small repository, breaks one thing in the real configuration and expects the checker to name it.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CHECKER = REPO / "scripts" / "check_dependabot.py"
REAL = REPO / ".github" / "dependabot.yml"


def build(root: Path, mutate: Callable[[str], str] | None = None, extra: dict[str, str] | None = None) -> Path:
    """A repository with every kind of dependency file the real one has, and the (mutated) real config."""
    files = {
        "uv.lock": "",
        "pyproject.toml": "",
        "pnpm-lock.yaml": "",
        "package.json": "{}",
        "packages/contracts/package.json": "{}",
        "apps/web/.gitkeep": "",
        "infrastructure/compose/compose.yaml": "services: {}\n",
        ".github/workflows/ci.yml": "name: x\n",
        ".github/actions/setup/action.yml": "name: x\n",
        **(extra or {}),
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    config = REAL.read_text(encoding="utf-8")
    if mutate:
        mutated = mutate(config)
        assert mutated != config, "the mutation changed nothing: the test is wrong"
        config = mutated
    (root / ".github" / "dependabot.yml").write_text(config, encoding="utf-8")
    return root


def run(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), "--root", str(root)], capture_output=True, text=True, check=False
    )


def codes(result: subprocess.CompletedProcess[str]) -> set[str]:
    return {
        parts[1] for line in result.stdout.splitlines() if len(parts := line.split()) >= 2 and parts[0].endswith(":")
    }


def test_the_real_configuration_passes() -> None:
    result = run(REPO)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_copy_of_the_real_configuration_passes(tmp_path: Path) -> None:
    result = run(build(tmp_path))
    assert result.returncode == 0, result.stdout


def drop_ecosystem(name: str) -> Callable[[str], str]:
    def mutate(text: str) -> str:
        pattern = rf'  - package-ecosystem: "{re.escape(name)}"\n(?:    .*\n|\n)*?(?=  - package-ecosystem|\Z)'
        return re.sub(pattern, "", text)

    return mutate


BREAKS: list[tuple[str, str, Callable[[str], str]]] = [
    ("no_uv", "DB-ECOSYSTEM", drop_ecosystem("uv")),
    ("no_npm", "DB-ECOSYSTEM", drop_ecosystem("npm")),
    ("no_docker_compose", "DB-ECOSYSTEM", drop_ecosystem("docker-compose")),
    ("no_github_actions", "DB-ECOSYSTEM", drop_ecosystem("github-actions")),
    ("package_directory_not_covered", "DB-DIRECTORY", lambda t: t.replace('      - "/packages/*"\n', "")),
    ("glob_that_matches_nothing", "DB-DIRECTORY", lambda t: t.replace('      - "/apps/*"\n', '      - "/nothing/*"\n')),
    ("composite_action_not_covered", "DB-DIRECTORY", lambda t: t.replace('      - "/.github/actions/setup"\n', "")),
    (
        "directory_that_does_not_exist",
        "DB-DIRECTORY",
        lambda t: t.replace('directory: "/infrastructure/compose"', 'directory: "/infrastructure/nope"'),
    ),
    (
        "no_schedule",
        "DB-SCHEDULE",
        lambda t: re.sub(r"    schedule:\n      interval: .*\n      day: .*\n", "", t, count=1),
    ),
    ("no_cooldown", "DB-COOLDOWN", lambda t: re.sub(r"    cooldown:\n      default-days: \d+\n", "", t, count=1)),
    ("cooldown_zero", "DB-COOLDOWN", lambda t: re.sub(r"default-days: \d+", "default-days: 0", t, count=1)),
    ("wrong_version", "DB-FILE", lambda t: t.replace("version: 2", "version: 1")),
    (
        "no_commit_prefix",
        "DB-COMMIT",
        lambda t: re.sub(r'    commit-message:\n      prefix: "[^"]*"\n', "", t, count=1),
    ),
    ("non_conventional_prefix", "DB-COMMIT", lambda t: re.sub(r'prefix: "[^"]*"', 'prefix: "Bump"', t, count=1)),
    (
        "unknown_ecosystem",
        "DB-ECOSYSTEM",
        lambda t: t.replace('package-ecosystem: "uv"', 'package-ecosystem: "unknown-thing"', 1),
    ),
]


@pytest.mark.parametrize(("name", "code", "mutate"), BREAKS, ids=[b[0] for b in BREAKS])
def test_each_gap_is_reported(tmp_path: Path, name: str, code: str, mutate: Callable[[str], str]) -> None:
    result = run(build(tmp_path, mutate))
    assert result.returncode == 1, result.stdout
    assert code in codes(result), result.stdout


def test_a_new_package_json_must_be_covered(tmp_path: Path) -> None:
    result = run(build(tmp_path, extra={"tools/thing/package.json": "{}"}))
    assert result.returncode == 1
    assert "DB-DIRECTORY" in codes(result)
    assert "tools/thing" in result.stdout


def test_a_new_workspace_package_is_covered_by_the_glob_without_editing_the_config(tmp_path: Path) -> None:
    """#134: adding an app or a package must not need a hand edit of dependabot.yml."""
    extra = {"apps/web/package.json": "{}", "packages/web-kit/package.json": "{}"}
    result = run(build(tmp_path, extra=extra))
    assert result.returncode == 0, result.stdout


def test_a_glob_covers_one_folder_level_only(tmp_path: Path) -> None:
    result = run(build(tmp_path, extra={"packages/contracts/nested/package.json": "{}"}))
    assert "DB-DIRECTORY" in codes(result)
    assert "/packages/contracts/nested" in result.stdout


def test_a_new_composite_action_must_be_covered(tmp_path: Path) -> None:
    result = run(build(tmp_path, extra={".github/actions/other/action.yml": "name: x\n"}))
    assert "DB-DIRECTORY" in codes(result)


def test_a_new_compose_file_directory_must_be_covered(tmp_path: Path) -> None:
    result = run(build(tmp_path, extra={"infrastructure/other/compose.yaml": "services: {}\n"}))
    assert "DB-DIRECTORY" in codes(result)


def test_an_ecosystem_that_is_not_in_the_repository_is_not_required(tmp_path: Path) -> None:
    root = build(tmp_path)
    (root / "infrastructure" / "compose" / "compose.yaml").unlink()
    (root / "infrastructure" / "compose").rmdir()
    result = run(root)
    # the configured docker-compose entry now points at a directory that is gone, and that is reported; but a
    # repository with no compose file never needs a docker-compose entry
    assert "DB-ECOSYSTEM" not in codes(result)


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    result = run(tmp_path)
    assert result.returncode == 1
    assert "DB-FILE" in codes(result)


@pytest.mark.parametrize("text", ["", "{not yaml: [", "- a\n", "just text\n", "version: 2\n"])
def test_unreadable_or_empty_config_is_a_finding_not_a_crash(tmp_path: Path, text: str) -> None:
    root = build(tmp_path)
    (root / ".github" / "dependabot.yml").write_text(text, encoding="utf-8")
    result = run(root)
    assert result.returncode == 1
    assert "DB-FILE" in codes(result)
    assert "Traceback" not in result.stderr


def test_the_real_configuration_is_valid_against_githubs_schema() -> None:
    import json

    import yaml
    from jsonschema import Draft7Validator

    schema = json.loads((REPO / "tests" / "repo" / "data" / "dependabot-2.0.schema.json").read_text(encoding="utf-8"))
    config = yaml.safe_load(REAL.read_text(encoding="utf-8"))
    errors = [
        f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in Draft7Validator(schema).iter_errors(config)
    ]
    assert not errors, errors


# --- git-ignored folders (issue #143) ---------------------------------------------------------------


def git_repo(root: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".gitignore").write_text(".claude/worktrees/\n", encoding="utf-8")
    return root


def test_files_in_a_git_ignored_folder_are_not_part_of_the_repository(tmp_path: Path) -> None:
    # A Claude Code worktree is a full copy of the repository in a git-ignored folder.
    worktree = {
        ".claude/worktrees/wt/package.json": "{}",
        ".claude/worktrees/wt/packages/contracts/package.json": "{}",
        ".claude/worktrees/wt/infrastructure/compose/compose.yaml": "services: {}\n",
    }
    result = run(build(git_repo(tmp_path), extra=worktree))
    assert result.returncode == 0, result.stdout


def test_a_new_unstaged_manifest_is_still_reported_in_a_git_repository(tmp_path: Path) -> None:
    # A folder no /apps/* or /packages/* glob covers, so only the unstaged file itself can make it a finding.
    result = run(build(git_repo(tmp_path), extra={"tools/thing/package.json": "{}"}))
    assert result.returncode == 1
    assert "/tools/thing" in result.stdout
