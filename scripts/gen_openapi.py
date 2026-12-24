#!/usr/bin/env python3
"""Write docs/api/openapi.json from the reference service, or check that it is current (issue #86).

The OpenAPI document is generated from the FastAPI app's typed handlers (ADR-0004), never edited by hand. The
output is deterministic (sorted keys, two-space indent, trailing newline), so a stale file is a plain diff. The app
is built with fixed settings and never connects to a database.

  gen_openapi.py            rewrite docs/api/openapi.json
  gen_openapi.py --check    exit 1 if the file is missing or differs (OPENAPI-STALE)

Run: uv run python scripts/gen_openapi.py [--root DIR] [--check]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TARGET = Path("docs") / "api" / "openapi.json"


def render() -> str:
    from rex_api.app import create_api
    from rex_api.settings import ApiSettings
    from rex_service_kit.broker import Message

    # Explicit values win over any REX_* variable in the environment, so the output never depends on it.
    # The artifacts router only mounts when broker AND storage are wired (issue #269):
    # the contract must document the real route set, so generation passes inert stubs —
    # handlers never execute during app.openapi(), only their signatures are inspected.

    class _ContractBroker:
        async def publish(self, message: Message) -> None:  # pragma: no cover - never called
            raise AssertionError("the contract broker must never publish")

    class _ContractStorage:
        pass

    app = create_api(
        ApiSettings(environment="test", postgres_host="127.0.0.1", postgres_port=5432),
        broker=_ContractBroker(),
        storage=_ContractStorage(),
    )
    return json.dumps(app.openapi(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--check", action="store_true", help="fail if docs/api/openapi.json is stale")
    args = parser.parse_args(argv)
    target: Path = args.root / TARGET
    text = render()
    if args.check:
        current = target.read_text(encoding="utf-8") if target.is_file() else None
        if current != text:
            print(f"OPENAPI-STALE: {TARGET} is missing or out of date; run `just openapi`", file=sys.stderr)
            return 1
        print(f"openapi OK: {TARGET}")
        return 0
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(f"wrote {TARGET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
