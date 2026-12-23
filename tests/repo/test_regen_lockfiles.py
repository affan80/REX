"""A lockfile conflict is fixed by regenerating, never by hand (issue #135).

`scripts/regen_lockfiles.py` takes `origin/dev`'s `uv.lock` and `pnpm-lock.yaml` and regenerates them with the
pinned uv and pnpm. These tests use a real local `origin`, a real git merge conflict, and fake pinned tools in
the tools cache (REX_TOOLS_DIR), so nothing here needs the network. The fake tools append a line that names
the lockfile content they started from, which proves the result was built from dev's file.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "regen_lockfiles.py"
BOOT = importlib.util.spec_from_file_location("rex_bootstrap_for_lock_tests", REPO / "scripts" / "bootstrap_tools.py")
assert BOOT and BOOT.loader
bt = importlib.util.module_from_spec(BOOT)
BOOT.loader.exec_module(bt)

PLATFORM = bt.detect_platform()
pytestmark = pytest.mark.skipif(PLATFORM == "unsupported", reason="no pinned tools for this platform")

FAKE_UV = """#!/bin/sh
if [ -n "$FAKE_FAIL" ]; then echo "resolution failed: no matching version" >&2; exit 1; fi
[ "$1" = "lock" ] || exit 9
printf '# pinned-uv regenerated; started from: %s\\n' "$(head -n 1 uv.lock)" >> uv.lock
"""
FAKE_PNPM = """#!/bin/sh
[ "$1 $2" = "install --lockfile-only" ] || exit 9
printf '# pinned-pnpm regenerated; started from: %s\\n' "$(head -n 1 pnpm-lock.yaml)" >> pnpm-lock.yaml
"""


def git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=check)


def pins() -> dict[str, str]:
    return bt.read_pins(REPO)


def fake_tools(cache: Path) -> None:
    scripts = {"uv": FAKE_UV, "pnpm": FAKE_PNPM}
    for tool, spec in bt.SPECS.items():
        folder = bt.bin_dir(cache, tool, pins()[tool], PLATFORM)
        folder.mkdir(parents=True)
        for name in spec.executables:
            path = folder / name
            path.write_text(scripts.get(name, "#!/bin/sh\nexit 0\n"))
            path.chmod(0o755)


class World:
    """An `origin` with a `dev` branch, a clone of it, and the pinned tools in a private cache."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.origin = tmp_path / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "dev", str(self.origin)], check=True)
        self.root = tmp_path / "work"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.root)], check=True, capture_output=True)
        git(self.root, "config", "user.email", "t@example.com")
        git(self.root, "config", "user.name", "t")
        git(self.root, "switch", "-q", "-c", "dev")
        (self.root / ".tool-versions").write_text((REPO / ".tool-versions").read_text())
        self.write("uv.lock", "dev uv lock v1\n")
        self.write("pnpm-lock.yaml", "dev pnpm lock v1\n")
        self.write("pyproject.toml", "[project]\nname='x'\n")
        self.commit("base")
        git(self.root, "push", "-q", "-u", "origin", "dev")
        self.cache = tmp_path / "tools"
        fake_tools(self.cache)

    def write(self, name: str, text: str) -> None:
        (self.root / name).write_text(text, encoding="utf-8")

    def read(self, name: str) -> str:
        return (self.root / name).read_text(encoding="utf-8")

    def commit(self, message: str) -> None:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", message)

    def advance_dev_elsewhere(self, uv: str, pnpm: str) -> None:
        """Another contributor's merged change to the lockfiles, pushed to origin but not fetched here."""
        other = self.tmp / "other"
        subprocess.run(["git", "clone", "-q", str(self.origin), str(other)], check=True, capture_output=True)
        git(other, "config", "user.email", "o@example.com")
        git(other, "config", "user.name", "o")
        (other / "uv.lock").write_text(uv)
        (other / "pnpm-lock.yaml").write_text(pnpm)
        git(other, "add", "-A")
        git(other, "commit", "-q", "-m", "dev moves on")
        git(other, "push", "-q", "origin", "dev")

    def run(self, *args: str, env: dict | None = None, root: Path | None = None) -> subprocess.CompletedProcess:
        full = {**os.environ, "REX_TOOLS_DIR": str(self.cache), **(env or {})}
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(root or self.root), *args],
            capture_output=True,
            text=True,
            env=full,
            check=False,
            timeout=120,
        )


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


# --- regenerating from dev ---------------------------------------------------------


def test_the_lockfiles_are_rebuilt_from_dev_with_the_pinned_tools(world: World) -> None:
    git(world.root, "switch", "-q", "-c", "feature")
    world.write("uv.lock", "branch uv lock, hand edited\n")
    world.write("pnpm-lock.yaml", "branch pnpm lock, hand edited\n")
    world.commit("branch lockfiles")
    result = world.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert world.read("uv.lock") == "dev uv lock v1\n# pinned-uv regenerated; started from: dev uv lock v1\n"
    assert (
        world.read("pnpm-lock.yaml") == "dev pnpm lock v1\n# pinned-pnpm regenerated; started from: dev pnpm lock v1\n"
    )
    assert "hand edited" not in world.read("uv.lock") + world.read("pnpm-lock.yaml")


def test_it_fetches_dev_first_so_a_stale_local_origin_dev_does_not_matter(world: World) -> None:
    world.advance_dev_elsewhere("dev uv lock v2\n", "dev pnpm lock v2\n")
    git(world.root, "switch", "-q", "-c", "feature")
    result = world.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert world.read("uv.lock").startswith("dev uv lock v2\n")


def test_no_fetch_uses_the_ref_as_it_is(world: World) -> None:
    world.advance_dev_elsewhere("dev uv lock v2\n", "dev pnpm lock v2\n")
    result = world.run("--no-fetch")
    assert result.returncode == 0, result.stdout + result.stderr
    assert world.read("uv.lock").startswith("dev uv lock v1\n")


def test_a_real_merge_conflict_in_the_lockfiles_is_resolved_by_regenerating(world: World) -> None:
    git(world.root, "switch", "-q", "-c", "feature")
    world.write("uv.lock", "feature uv lock\n")
    world.write("pnpm-lock.yaml", "feature pnpm lock\n")
    world.commit("feature changes the lockfiles")
    world.advance_dev_elsewhere("dev uv lock v2\n", "dev pnpm lock v2\n")
    git(world.root, "fetch", "-q", "origin", "dev")
    merge = git(world.root, "merge", "origin/dev", check=False)
    assert merge.returncode != 0 and "<<<<<<<" in world.read("uv.lock"), "expected a real conflict"
    assert git(world.root, "ls-files", "-u").stdout.strip(), "expected unmerged paths"

    result = world.run()
    assert result.returncode == 0, result.stdout + result.stderr
    for name in ("uv.lock", "pnpm-lock.yaml"):
        text = world.read(name)
        assert "<<<<<<<" not in text and ">>>>>>>" not in text and "=======" not in text
        assert "dev " in text and "v2" in text.splitlines()[0]
    assert git(world.root, "ls-files", "-u").stdout.strip() == "", "the conflict is marked resolved"
    assert git(world.root, "commit", "-q", "--no-edit", check=False).returncode == 0


def test_the_pinned_tools_are_used_not_whatever_is_on_path(world: World, tmp_path: Path) -> None:
    decoys = tmp_path / "decoys"
    decoys.mkdir()
    for name in ("uv", "pnpm"):
        (decoys / name).write_text(f"#!/bin/sh\necho decoy-{name} >> {name}.lock\n")
        (decoys / name).chmod(0o755)
    result = world.run(env={"PATH": f"{decoys}{os.pathsep}{os.environ['PATH']}"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "pinned-uv" in world.read("uv.lock") and "decoy" not in world.read("uv.lock")
    assert "pinned-pnpm" in world.read("pnpm-lock.yaml")


def test_the_lockfiles_are_staged_and_nothing_else_is_touched(world: World) -> None:
    git(world.root, "switch", "-q", "-c", "feature")
    world.write("README.md", "mine\n")
    world.commit("readme")
    world.write("README.md", "edited but not committed\n")
    (world.root / "scratch.txt").write_text("untracked\n")
    pyproject = world.read("pyproject.toml")
    assert world.run().returncode == 0
    assert git(world.root, "diff", "--cached", "--name-only").stdout.split() == ["pnpm-lock.yaml", "uv.lock"]
    assert git(world.root, "diff", "--name-only").stdout.split() == ["README.md"]
    assert world.read("README.md") == "edited but not committed\n"
    assert (world.root / "scratch.txt").read_text() == "untracked\n"
    assert world.read("pyproject.toml") == pyproject


# --- when something goes wrong ------------------------------------------------------


def test_a_tool_failure_restores_the_files_and_names_the_command(world: World) -> None:
    git(world.root, "switch", "-q", "-c", "feature")
    world.write("uv.lock", "branch uv lock\n")
    world.commit("branch lock")
    world.write("uv.lock", "branch uv lock, uncommitted edit\n")
    result = world.run(env={"FAKE_FAIL": "1"})
    assert result.returncode == 1
    assert "LOCK-TOOL" in result.stdout + result.stderr and "uv lock" in result.stdout + result.stderr
    assert "resolution failed" in result.stdout + result.stderr
    assert world.read("uv.lock") == "branch uv lock, uncommitted edit\n"
    assert world.read("pnpm-lock.yaml") == "dev pnpm lock v1\n"


def test_an_unknown_ref_changes_nothing(world: World) -> None:
    result = world.run("--ref", "origin/nope", "--no-fetch")
    assert result.returncode == 2 and "LOCK-REF" in result.stdout + result.stderr
    assert world.read("uv.lock") == "dev uv lock v1\n"


def test_a_failed_fetch_is_reported(world: World) -> None:
    git(world.root, "remote", "set-url", "origin", str(world.tmp / "does-not-exist.git"))
    result = world.run()
    assert result.returncode == 2 and "LOCK-FETCH" in result.stdout + result.stderr


def test_a_ref_without_a_lockfile_is_reported(world: World) -> None:
    git(world.root, "rm", "-q", "pnpm-lock.yaml")
    world.commit("drop pnpm lock")
    git(world.root, "push", "-q", "origin", "dev")
    result = world.run()
    assert (
        result.returncode == 2
        and "LOCK-REF" in result.stdout + result.stderr
        and "pnpm-lock.yaml" in result.stdout + result.stderr
    )


def test_a_directory_that_is_not_a_git_repository_is_reported(world: World, tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    result = world.run(root=plain)
    assert result.returncode == 2 and "LOCK-GIT" in result.stdout + result.stderr


# --- wiring ------------------------------------------------------------------------


def test_the_script_uses_only_the_standard_library_and_the_bootstrap_module() -> None:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 10))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported <= set(sys.stdlib_module_names) | {"__future__", "bootstrap_tools"}, imported


def test_a_just_recipe_and_the_contributing_guide_name_the_script() -> None:
    assert "python3 scripts/regen_lockfiles.py" in (REPO / "justfile").read_text(encoding="utf-8")
    contributing = (REPO / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "regen_lockfiles.py" in contributing and "never resolve" in contributing.lower()
