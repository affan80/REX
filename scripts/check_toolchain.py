#!/usr/bin/env python3
"""Toolchain doctor for REX (issue #34).

Compares the tools on PATH with the exact versions pinned in .tool-versions, so
people, agents and CI all run the same toolchain.

  PINS-FILE     .tool-versions is missing or unreadable
  TOOL-MISSING  a pinned tool is not on PATH
  TOOL-VERSION  a tool reports a different version, or no version at all

Python is not checked here: uv installs the pinned interpreter from .python-version.
scripts/bootstrap_tools.py installs the other four, so every message here points to it.
Every problem is reported, not just the first. Output: '<tool>: <CODE> <detail>'
per finding; exit 1 if any, else 0. Standard library only, so it runs before setup.
Run: python3 scripts/check_toolchain.py [--root DIR]
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

# .tool-versions name -> (executable, argument that prints its version)
CHECKED = {
    "nodejs": ("node", "--version"),
    "pnpm": ("pnpm", "--version"),
    "uv": ("uv", "--version"),
    "just": ("just", "--version"),
    "golang": ("go", "version"),
}
VERSION = re.compile(r"\d+\.\d+\.\d+")
HELP = (
    "fix it with one command, which installs the pinned tools into ~/.cache/rex-tools without touching the system: "
    "python3 scripts/bootstrap_tools.py run -- just setup (see 'Dev environment' in CONTRIBUTING.md)"
)


def read_pins(root: Path) -> dict[str, str] | None:
    try:
        text = (root / ".tool-versions").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    pins: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) == 2:
            pins[parts[0]] = parts[1]
    return pins


def installed_version(executable: str, flag: str) -> str | None:
    try:
        out = subprocess.run([executable, flag], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    match = VERSION.search(out.stdout) if out.returncode == 0 else None
    return match.group(0) if match else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX toolchain doctor")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    root = parser.parse_args(argv).root.resolve()
    pins = read_pins(root)
    if pins is None:
        print(f".tool-versions: PINS-FILE missing or unreadable under {root}; {HELP}")
        return 1
    problems: list[str] = []
    for name, (executable, flag) in CHECKED.items():
        wanted = pins.get(name)
        if wanted is None:
            problems.append(f"{executable}: PINS-FILE {name} is not pinned in .tool-versions")
        elif shutil.which(executable) is None:
            problems.append(f"{executable}: TOOL-MISSING needs {wanted}; {HELP}")
        else:
            found = installed_version(executable, flag)
            if found != wanted:
                problems.append(
                    f"{executable}: TOOL-VERSION needs {wanted}, found {found or 'no readable version'}; {HELP}"
                )
    if problems:
        print("\n".join(problems))
        return 1
    print("toolchain OK: " + ", ".join(f"{n} {pins[n]}" for n in CHECKED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
