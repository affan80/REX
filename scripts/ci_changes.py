#!/usr/bin/env python3
"""Which parts of the monorepo does a change touch? (issue #18)

CI jobs use the answer as path filters. Outputs are `key=value` lines, written to $GITHUB_OUTPUT:

  all             true when the change can affect everything (root config, lockfiles, CI, scripts, repo tests)
                  or when the change cannot be read: unknown paths, a missing base commit, a manual run
  python          Python code or its tests changed
  typescript      TypeScript code or its tests changed
  infrastructure  deployment code changed
  docs            documentation changed
  stack           the change can touch the database, cache or object store, so the Python tests that need
                  the dev stack (Postgres, Valkey, S3 storage) should run against it
  areas           JSON list of changed apps, services, workers and packages, e.g. ["packages/contracts","services/api"]

The rule when in doubt is to run everything: a skipped check is worse than a wasted one.

Run: python3 scripts/ci_changes.py --base <sha> --head <sha> --event <name>
     python3 scripts/ci_changes.py --files-from-stdin
"""

from __future__ import annotations

import argparse
import json
import posixpath
import subprocess
import sys

ZERO_SHA = "0" * 40
DIFF_EVENTS = {"pull_request", "push"}

# Changes to these affect every area.
GLOBAL_FILES = {
    "justfile",
    "pyproject.toml",
    "uv.lock",
    "package.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    ".tool-versions",
    ".python-version",
    ".node-version",
    ".gitignore",
    ".gitattributes",
    ".editorconfig",
    ".env.example",
    "LICENSE",
    "NOTICE",
}
GLOBAL_PREFIXES = (".github/", ".claude/", "scripts/", "tests/repo/")
# Package name -> languages. A package that is not listed here counts as both.
PACKAGE_LANGUAGES = {
    "contracts": {"python", "typescript"},
    "typescript-sdk": {"typescript"},
    "python-sdk": {"python"},
    "shared-config": {"python"},
    "cli": {"python"},
    "plugin-sdk": {"python"},
    "tool-adapters": {"python"},
}
TEST_LANGUAGES = {
    "contract": {"python"},
    "integration": {"python"},
    "security": {"python"},
    "performance": {"python"},
    "end-to-end": {"python", "typescript"},
}


class Result:
    def __init__(self) -> None:
        self.everything = False
        self.languages: set[str] = set()
        self.infrastructure = False
        self.docs = False
        self.stack = False
        self.areas: set[str] = set()

    def render(self) -> str:
        every = self.everything
        flags = {
            "all": every,
            "python": every or "python" in self.languages,
            "typescript": every or "typescript" in self.languages,
            "infrastructure": every or self.infrastructure,
            "docs": every or self.docs,
            "stack": every or self.stack,
        }
        lines = [f"{key}={'true' if value else 'false'}" for key, value in flags.items()]
        lines.append("areas=" + json.dumps(sorted(self.areas)))
        return "\n".join(lines)


def classify(paths: list[str]) -> Result:
    result = Result()
    for raw in paths:
        path = posixpath.normpath(raw.strip().replace("\\", "/"))
        parts = path.split("/")
        if not raw.strip() or path.startswith(("/", "..")) or ".." in parts or path == ".":
            result.everything = True
            continue
        if path in GLOBAL_FILES or path.startswith(GLOBAL_PREFIXES):
            result.everything = True
            continue
        top = parts[0]
        if len(parts) == 1:
            if top.endswith(".md"):
                result.docs = True
            else:
                result.everything = True  # an unknown root file
        elif top == "docs":
            result.docs = True
        elif top == "infrastructure":
            result.infrastructure = True
            result.stack = result.stack or parts[1:2] == ["compose"]
        elif top == "database":
            result.languages.add("python")
            result.stack = True
        elif top == "apps":
            result.languages.add("typescript")
            result.areas.add("/".join(parts[:2]))
        elif top in {"services", "workers"}:
            result.languages.add("python")
            result.stack = True
            result.areas.add("/".join(parts[:2]))
        elif top == "packages" and len(parts) >= 2:
            result.languages |= PACKAGE_LANGUAGES.get(parts[1], {"python", "typescript"})
            result.areas.add("/".join(parts[:2]))
        elif top == "tests" and len(parts) >= 2 and parts[1] in TEST_LANGUAGES:
            result.languages |= TEST_LANGUAGES[parts[1]]
            result.stack = result.stack or parts[1] == "integration"
        else:
            result.everything = True
    return result


def changed_files(base: str, head: str) -> list[str] | None:
    """Files changed between two commits, or None if git cannot say."""
    if not base or base == ZERO_SHA or not head:
        return None
    try:
        proc = subprocess.run(
            ["git", "diff", "--name-only", "--no-renames", "-z", base, head],
            capture_output=True,
            check=False,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return [name for name in proc.stdout.decode("utf-8", errors="replace").split("\0") if name]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX change detection for CI path filters")
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="")
    parser.add_argument("--event", default="")
    parser.add_argument(
        "--files-from-stdin", action="store_true", help="read the changed paths, one per line, instead of asking git"
    )
    args = parser.parse_args(argv)

    if args.files_from_stdin:
        files: list[str] | None = [line for line in sys.stdin.read().splitlines() if line.strip()]
    elif args.event not in DIFF_EVENTS:
        files = None
    else:
        files = changed_files(args.base, args.head)

    if files is None:
        result = Result()
        result.everything = True
    else:
        result = classify(files)
    print(result.render())
    return 0


if __name__ == "__main__":
    sys.exit(main())
