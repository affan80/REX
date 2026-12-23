"""List notes for one project.

Usage:
  REX_API_URL=https://rex.example.com REX_TOKEN=... uv run python packages/python-sdk/examples/list_notes.py <project-id>
"""

from __future__ import annotations

import os
import sys

from rex_sdk import RexApiError, RexClient, iter_notes


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: list_notes.py <project-id>", file=sys.stderr)
        return 2
    client = RexClient(
        os.environ.get("REX_API_URL", "http://127.0.0.1:8000"),
        authenticate=lambda: (
            {"Authorization": f"Bearer {os.environ['REX_TOKEN']}"} if os.environ.get("REX_TOKEN") else {}
        ),
    )
    try:
        for note in iter_notes(client, sys.argv[1]):
            print(note.body)
    except RexApiError as exc:
        print(f"{exc.code}: {exc} (request {exc.request_id})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
