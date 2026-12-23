#!/usr/bin/env python3
"""Regenerate uv.lock and pnpm-lock.yaml from origin/dev with the pinned tools (issue #135).

A merge conflict in a lockfile is never resolved by hand. This takes `origin/dev`'s `uv.lock` and
`pnpm-lock.yaml`, then runs `uv lock` and `pnpm install --lockfile-only` (the versions pinned in
`.tool-versions`, installed by scripts/bootstrap_tools.py) so the result contains dev's pins plus whatever
this branch's `pyproject.toml` and `package.json` files now ask for. The two files are then staged, which also
marks a conflict in them as resolved. Nothing else in the working tree is touched. Standard library only.

  1. fetch the ref (unless --no-fetch), read the two lockfiles from it
  2. put them in the working tree and regenerate with the pinned tools
  3. `git add` both; on any failure the working-tree files are put back exactly as they were

  LOCK-GIT    this is not a git repository
  LOCK-FETCH  `git fetch` failed
  LOCK-REF    the ref does not exist or does not hold a lockfile
  LOCK-TOOL   a pinned tool failed (its output is shown above this line); the files are restored
  LOCK-STAGE  `git add` failed

Needs network (the tools resolve packages) unless the tools' caches already hold everything.
Exit codes: 0 done, 1 a tool failed, 2 anything else.
Run: python3 scripts/regen_lockfiles.py [--root DIR] [--ref origin/dev] [--no-fetch]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

import bootstrap_tools as bt

LOCKFILES = ("uv.lock", "pnpm-lock.yaml")
COMMANDS = (("uv", ["uv", "lock"]), ("pnpm", ["pnpm", "install", "--lockfile-only"]))


class LockError(Exception):
    def __init__(self, code: str, detail: str, exit_code: int = 2) -> None:
        super().__init__(f"{code} {detail}")
        self.exit_code = exit_code


def git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        raise LockError("LOCK-GIT", f"cannot run git: {exc}") from exc


def lockfiles_at(root: Path, ref: str) -> dict[str, bytes]:
    if git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode != 0:
        raise LockError("LOCK-REF", f"`{ref}` does not exist (fetch it, or pass --ref)")
    found = {}
    for name in LOCKFILES:
        shown = git(root, "show", f"{ref}:{name}")
        if shown.returncode != 0:
            raise LockError("LOCK-REF", f"`{ref}` has no {name}")
        found[name] = shown.stdout
    return found


def regenerate(root: Path, ref: str, fetch: bool) -> None:
    if git(root, "rev-parse", "--git-dir").returncode != 0:
        raise LockError("LOCK-GIT", f"{root} is not a git repository")
    if fetch and "/" in ref:
        remote, _, branch = ref.partition("/")
        fetched = git(root, "fetch", "--quiet", remote, branch)
        if fetched.returncode != 0:
            raise LockError(
                "LOCK-FETCH", f"git fetch {remote} {branch} failed: {fetched.stderr.decode(errors='replace').strip()}"
            )
    wanted = lockfiles_at(root, ref)
    pins = bt.read_pins(root)
    if pins is None:
        raise LockError("LOCK-PINS", f".tool-versions is missing or unreadable under {root}")
    folders = bt.install_all(bt.tools_dir(), pins, bt.detect_platform())
    env = dict(os.environ)
    env["PATH"] = bt.path_with(folders, env.get("PATH", ""))

    originals = {name: (root / name).read_bytes() if (root / name).exists() else None for name in LOCKFILES}
    try:
        for name, content in wanted.items():
            (root / name).write_bytes(content)
        for tool, command in COMMANDS:
            try:
                done = subprocess.run(command, cwd=root, env=env, check=False)
            except OSError as exc:
                raise LockError("LOCK-TOOL", f"`{' '.join(command)}` could not run: {exc}", 1) from exc
            if done.returncode != 0:
                raise LockError(
                    "LOCK-TOOL",
                    f"`{' '.join(command)}` ({tool} {pins[tool]}) failed with exit code {done.returncode}",
                    1,
                )
    except BaseException:
        for name, before in originals.items():
            if before is None:
                (root / name).unlink(missing_ok=True)
            else:
                (root / name).write_bytes(before)
        raise
    staged = git(root, "add", "--", *LOCKFILES)
    if staged.returncode != 0:
        raise LockError("LOCK-STAGE", f"git add failed: {staged.stderr.decode(errors='replace').strip()}")
    print(
        f"regenerated {' and '.join(LOCKFILES)} from {ref} with uv {pins['uv']} and pnpm {pins['pnpm']}; both are staged"
    )
    print("next: commit (or `git merge --continue` if you were resolving a conflict)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the lockfiles from origin/dev with the pinned tools")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument(
        "--ref", default="origin/dev", help="the branch whose lockfiles to start from (default origin/dev)"
    )
    parser.add_argument("--no-fetch", action="store_true", help="use the ref as it is, without `git fetch`")
    args = parser.parse_args(argv)
    try:
        regenerate(args.root.resolve(), args.ref, fetch=not args.no_fetch)
    except LockError as exc:
        print(exc, file=sys.stderr)
        return exc.exit_code
    except bt.InstallError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
