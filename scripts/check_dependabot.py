#!/usr/bin/env python3
"""Dependabot configuration checker for REX (issue #22, hard rule 14).

Checks `.github/dependabot.yml` against what is actually in the repository:

  DB-FILE        the file is missing, unreadable, or not a version 2 configuration
  DB-ECOSYSTEM   an ecosystem that is present in the repository is not configured, or one is unknown
                 (uv for uv.lock, npm for package.json, docker-compose for compose files, github-actions
                 for workflows)
  DB-DIRECTORY   a directory that holds a manifest, compose file or composite action is not covered, or a
                 configured directory does not exist (a glob such as /packages/* must match at least one;
                 like Dependabot's, each * matches within one folder level)
  DB-SCHEDULE    an entry has no update schedule
  DB-COOLDOWN    an entry has no cooldown of at least one day (a new release waits before it is proposed)
  DB-COMMIT      an entry's commit-message prefix is not a Conventional Commits type, e.g. chore(deps)

Output: '<path>: <CODE> <detail>' per finding; exit 1 if any, else 0.
Run: uv run python scripts/check_dependabot.py [--root DIR]
"""

from __future__ import annotations

import argparse
import fnmatch
import posixpath
import re
import subprocess
import sys
from pathlib import Path

import yaml

CONFIG = ".github/dependabot.yml"
KNOWN = {
    "uv",
    "npm",
    "docker-compose",
    "github-actions",
    "docker",
    "pip",
    "cargo",
    "gomod",
    "maven",
    "gradle",
    "nuget",
    "bundler",
    "composer",
}
CONVENTIONAL = re.compile(r"^(feat|fix|docs|test|refactor|perf|build|ci|chore|revert)(\([a-z0-9-]+\))?$")
IGNORED_PARTS = {"node_modules", ".venv", ".git", ".tools"}


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, code: str, detail: str) -> None:
        self.lines.append(f"{CONFIG}: {code} {detail}")


def git_ignored(root: Path, paths: list[Path]) -> set[Path]:
    """The paths git ignores (for example a Claude Code worktree under .claude/worktrees/, issue #143).

    Untracked files that are not ignored still count, so a new manifest is reported before it is staged.
    Outside a git repository, or without git, nothing is treated as ignored.
    """
    if not paths:
        return set()
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "--stdin", "-z"],
            input=b"\0".join(str(p.relative_to(root)).encode() for p in paths) + b"\0",
            capture_output=True,
            check=False,
        )
    except OSError:
        return set()
    if result.returncode not in (0, 1):  # 1: nothing ignored; 128: not a git repository
        return set()
    return {root / name.decode() for name in result.stdout.split(b"\0") if name}


def find(root: Path, pattern: str) -> list[Path]:
    found = [p for p in root.rglob(pattern) if p.is_file() and not IGNORED_PARTS & set(p.relative_to(root).parts)]
    ignored = git_ignored(root, found)
    return sorted(p for p in found if p not in ignored)


def directory_of(root: Path, path: Path) -> str:
    return (
        "/" + posixpath.dirname(path.relative_to(root).as_posix()).strip("/")
        if posixpath.dirname(path.relative_to(root).as_posix())
        else "/"
    )


def needed(root: Path) -> dict[str, set[str]]:
    """Ecosystem -> the directories that must be covered, from the files that exist."""
    want: dict[str, set[str]] = {}
    if (root / "uv.lock").is_file():
        want["uv"] = {"/"}
    packages = find(root, "package.json")
    if packages:
        want["npm"] = {directory_of(root, p) for p in packages}
    compose = [
        p
        for p in find(root, "*.yaml") + find(root, "*.yml")
        if p.name in {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
    ]
    if compose:
        want["docker-compose"] = {directory_of(root, p) for p in compose}
    if (root / ".github" / "workflows").is_dir():
        want["github-actions"] = {"/"} | {
            "/" + p.parent.relative_to(root).as_posix() for p in find(root / ".github" / "actions", "action.y*ml")
        }
    return want


def matches(pattern: str, directory: str) -> bool:
    """Does a configured directory, possibly a glob, cover this directory? A * never crosses a folder level."""
    if "*" not in pattern:
        return pattern == directory
    wanted, parts = pattern.split("/"), directory.split("/")
    return len(wanted) == len(parts) and all(fnmatch.fnmatchcase(p, w) for p, w in zip(parts, wanted, strict=True))


def existing(root: Path, pattern: str) -> bool:
    if "*" not in pattern:
        return (root / pattern.lstrip("/")).is_dir()
    return any(p.is_dir() for p in root.glob(pattern.lstrip("/")))


def covered(entry: dict) -> set[str]:
    directories = entry.get("directories")
    found = set(directories) if isinstance(directories, list) else set()
    if isinstance(entry.get("directory"), str):
        found.add(entry["directory"])
    return {d if d == "/" else d.rstrip("/") for d in found if isinstance(d, str)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX Dependabot configuration checker")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    root = parser.parse_args(argv).root.resolve()
    report = Report()
    path = root / CONFIG
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        report("DB-FILE", f"missing or unreadable ({type(exc).__name__})")
        print("\n".join(report.lines))
        return 1
    updates = data.get("updates") if isinstance(data, dict) else None
    if not isinstance(data, dict) or data.get("version") != 2 or not isinstance(updates, list) or not updates:
        report("DB-FILE", "must be a version 2 configuration with a non-empty `updates` list")
        print("\n".join(report.lines))
        return 1

    configured: dict[str, set[str]] = {}
    for entry in updates:
        if not isinstance(entry, dict):
            report("DB-FILE", "every update must be a mapping")
            continue
        ecosystem = str(entry.get("package-ecosystem"))
        if ecosystem not in KNOWN:
            report("DB-ECOSYSTEM", f"unknown package-ecosystem {ecosystem!r}")
        configured.setdefault(ecosystem, set()).update(covered(entry))
        if not isinstance(entry.get("schedule"), dict) or not entry["schedule"].get("interval"):
            report("DB-SCHEDULE", f"{ecosystem}: needs schedule.interval")
        days = entry.get("cooldown", {}).get("default-days") if isinstance(entry.get("cooldown"), dict) else None
        if not isinstance(days, int) or isinstance(days, bool) or days < 1:
            report("DB-COOLDOWN", f"{ecosystem}: needs cooldown.default-days of at least 1")
        prefix = (
            entry.get("commit-message", {}).get("prefix") if isinstance(entry.get("commit-message"), dict) else None
        )
        if not isinstance(prefix, str) or not CONVENTIONAL.match(prefix):
            report(
                "DB-COMMIT",
                f"{ecosystem}: commit-message.prefix must be a Conventional Commits type such as chore(deps)",
            )
        for directory in covered(entry):
            if not existing(root, directory):
                report("DB-DIRECTORY", f"{ecosystem}: directory {directory} does not exist")

    for ecosystem, directories in needed(root).items():
        if ecosystem not in configured:
            report(
                "DB-ECOSYSTEM", f"the repository has {ecosystem} dependencies but Dependabot is not configured for them"
            )
            continue
        patterns = configured[ecosystem]
        for directory in sorted(d for d in directories if not any(matches(p, d) for p in patterns)):
            report("DB-DIRECTORY", f"{ecosystem}: {directory} has dependencies that Dependabot does not watch")

    if report.lines:
        print("\n".join(report.lines))
        return 1
    print(f"dependabot OK: {len(updates)} ecosystems configured")
    return 0


if __name__ == "__main__":
    sys.exit(main())
