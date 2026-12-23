#!/usr/bin/env python3
"""Migration guard for REX (#134): the layout rules and the squawk lint for database/migrations.

  MIG-*      a layout problem from rex_migrations.discover (names, up/down pairs, version gaps, ...)
  MIG-LINT   squawk found an unsafe change, as `<file>:<line>:<col>: warning: <rule> <message>`
  MIG-TOOL   squawk is missing or could not run (exit 2: a guard that cannot run never passes)

squawk runs with the repository's `.squawk.toml` (Postgres 18; each file assumed to be in a transaction, as
rex-migrate runs it; the timeout rules are off because rex-migrate sets both timeouts). Files that start with
`-- rex:no-transaction` are linted without the transaction assumption. Down files may drop the tables and
columns their up file created, so `ban-drop-table` and `ban-drop-column` are off for them; every other rule
still applies.

Output: one line per finding; exit 1 if any, else 0.
Run: uv run python scripts/check_migrations.py [--root DIR] [--squawk PATH]
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from rex_migrations import discover
from rex_migrations.discover import NO_TRANSACTION

REPO = Path(__file__).resolve().parents[1]
CONFIG = REPO / ".squawk.toml"
DOWN_ALLOWED = ["ban-drop-table", "ban-drop-column", "ban-drop-function"]


def squawk(binary: Path, root: Path, files: list[Path], *options: str) -> tuple[int, list[str]]:
    if not files:
        return 0, []
    try:
        result = subprocess.run(
            [
                str(binary),
                "--config",
                str(CONFIG),
                "--reporter",
                "gcc",
                *options,
                *(str(f.relative_to(root)) for f in files),
            ],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except OSError as error:
        return 2, [f"MIG-TOOL cannot run squawk at {binary} ({type(error).__name__})"]
    findings = [
        f"MIG-LINT {line}" for line in result.stdout.splitlines() if ": warning: " in line or ": error: " in line
    ]
    if result.returncode not in (0, 1) or (result.returncode == 1 and not findings):
        return 2, [f"MIG-TOOL squawk exited {result.returncode}: {result.stderr.strip()[:500]}"]
    return result.returncode, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX migration guard")
    parser.add_argument("--root", type=Path, default=REPO)
    parser.add_argument("--squawk", type=Path, default=Path(sys.executable).parent / "squawk")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    plan = discover(root)
    if plan.problems:
        print("\n".join(plan.problems))
        return 1

    def transactional(path: Path) -> bool:
        return not path.read_text(encoding="utf-8").lstrip().startswith(NO_TRANSACTION)

    ups = [m.up for ms in plan.contexts.values() for m in ms]
    downs = [m.down for ms in plan.contexts.values() for m in ms]
    exclude = "--exclude=" + ",".join(["require-lock-timeout", "require-statement-timeout", *DOWN_ALLOWED])
    runs = [
        squawk(args.squawk, root, [p for p in ups if transactional(p)]),
        squawk(args.squawk, root, [p for p in ups if not transactional(p)], "--no-assume-in-transaction"),
        squawk(args.squawk, root, [p for p in downs if transactional(p)], exclude),
        squawk(args.squawk, root, [p for p in downs if not transactional(p)], exclude, "--no-assume-in-transaction"),
    ]
    if not args.squawk.is_file():
        print(f"MIG-TOOL squawk is not installed at {args.squawk} (run `just setup`)")
        return 2
    lines = [line for _, found in runs for line in found]
    if any(code == 2 for code, _ in runs):
        print("\n".join(lines))
        return 2
    if lines:
        print("\n".join(lines))
        return 1
    print(f"migrations OK: {len(plan.contexts)} contexts, {len(ups) + len(downs)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
