#!/usr/bin/env python3
"""Check a commit message against Conventional Commits 1.0.0 (issue #33, CONTRIBUTING.md §4). Standard library only.

The commit-msg git hook (`.pre-commit-config.yaml`, installed by `just hooks`) runs it with the path of the message
file git wrote. The subject must be `type(scope)!: description`:

* `type` is one of TYPES (the list in CONTRIBUTING.md §4), lower case; `(scope)` and `!` (a breaking change) are optional;
* one space after the colon, a non-empty description that does not end with a full stop;
* at most 100 characters; a blank line between the subject and any body.

Lines starting with `#` are git's comments and are ignored. Messages git or GitHub write themselves (`Merge ...`,
`Revert "..."`) and autosquash prefixes (`fixup! `, `squash! `, `amend! `) are accepted.

Run: python3 scripts/check_commit_msg.py MESSAGE_FILE   (exit 0 ok, 1 not conventional, 2 unreadable)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

TYPES = ("build", "chore", "ci", "docs", "feat", "fix", "perf", "refactor", "revert", "test")
MAX_SUBJECT = 100
SUBJECT = re.compile(rf"(?P<type>{'|'.join(TYPES)})(?:\((?P<scope>[a-z0-9][a-z0-9._/-]*)\))?!?: (?P<description>\S.*)")
GENERATED = re.compile(r"(?:Merge (?:branch|pull request|remote-tracking branch|tag) |Revert \").*")
AUTOSQUASH = re.compile(r"(?:fixup|squash|amend)! ")
HELP = "use `type(scope): description`, see https://www.conventionalcommits.org/en/v1.0.0/ and CONTRIBUTING.md §4"


def problems(message: str) -> list[str]:
    """Return what is wrong with `message`; an empty list means it is a conventional commit message."""
    lines = [line for line in message.splitlines() if not line.startswith("#")]
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines or not lines[0].strip():
        return ["the message is empty"]
    subject = AUTOSQUASH.sub("", lines[0], count=1) if AUTOSQUASH.match(lines[0]) else lines[0]
    found: list[str] = []
    if len(lines) > 1 and lines[1].strip():
        found.append("leave a blank line between the subject and the body")
    if GENERATED.fullmatch(subject):
        return found
    if len(subject) > MAX_SUBJECT:
        found.append(f"the subject is {len(subject)} characters; the limit is {MAX_SUBJECT}")
    match = SUBJECT.fullmatch(subject)
    if not match:
        found.append(
            f"the subject {subject[:60]!r} is not `type(scope): description` with type one of {', '.join(TYPES)}"
        )
    elif match["description"].rstrip().endswith("."):
        found.append("the description must not end with a full stop")
    return found


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: check_commit_msg.py MESSAGE_FILE", file=sys.stderr)
        return 2
    try:
        message = Path(args[0]).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        print(f"check_commit_msg: cannot read the message: {error}", file=sys.stderr)
        return 2
    found = problems(message)
    for problem in found:
        print(f"COMMIT-MSG: {problem}", file=sys.stderr)
    if found:
        print(f"COMMIT-MSG: {HELP}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
