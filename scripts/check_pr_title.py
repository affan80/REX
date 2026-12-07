#!/usr/bin/env python3
"""Validate pull request titles against the repository's Conventional Commit policy."""

from __future__ import annotations

import os
import re
import sys

TITLE = re.compile(
    r"^(?:feat|fix|docs|test|refactor|perf|build|ci|chore|revert)"
    r"(?:\([a-z0-9][a-z0-9._/-]*\))?!?: [a-z0-9][^\r\n]*$"
)


def valid(title: str) -> bool:
    return (
        isinstance(title, str)
        and 1 <= len(title) <= 100
        and TITLE.fullmatch(title) is not None
        and not title.endswith(".")
    )


def main() -> int:
    title = os.environ.get("PR_TITLE", "")
    if not valid(title):
        print(
            "PR-TITLE invalid: use '<type>(<optional scope>): <lower-case imperative summary>', "
            "max 100 characters, no final period"
        )
        return 1
    print(f"PR-TITLE ok: {title}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
