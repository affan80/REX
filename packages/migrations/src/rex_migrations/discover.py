"""Read `database/migrations/<context>/NNNN_<name>.up.sql` and `.down.sql` into a plan, or report what is wrong.

Problems are `database/migrations/<path>: <CODE> <detail>`:

  MIG-CONTEXT    a context folder name is not a lowercase identifier, or is reserved (`public`, `pg_*`)
  MIG-NAME       a file is not `NNNN_<lowercase_name>.up.sql` or `.down.sql`, or sits outside a context folder
  MIG-PAIR       an up file has no down file, or a down file no up file
  MIG-DUPLICATE  two migrations in one context share a version
  MIG-GAP        versions do not run 0001, 0002, ... without a gap
  MIG-EMPTY      an up file has no SQL
  MIG-NOTX       a `-- rex:no-transaction` file holds more than one statement (it cannot be rolled back as a unit),
                 or a file without that header uses CONCURRENTLY (Postgres refuses it inside a transaction)

A context with any problem is left out of the plan, so the runner never applies half a history.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

MIGRATIONS = Path("database") / "migrations"
CONTEXT = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
RESERVED = re.compile(r"^(public|pg_.*|information_schema)$")
FILE = re.compile(r"^(?P<version>\d{4})_(?P<name>[a-z0-9][a-z0-9_]*)\.(?P<direction>up|down)\.sql$")
NO_TRANSACTION = "-- rex:no-transaction"
CONCURRENTLY = re.compile(r"\bconcurrently\b", re.IGNORECASE)


@dataclass(frozen=True)
class Migration:
    context: str
    version: int
    name: str
    up: Path
    down: Path
    checksum: str
    transactional: bool


@dataclass
class Plan:
    contexts: dict[str, list[Migration]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def statements(sql: str) -> list[str]:
    """Rough statement split for the one-statement rule: SQL without comments, split on `;`."""
    text = re.sub(r"--[^\n]*", "", sql)
    return [part for part in text.split(";") if part.strip()]


def notx_problems(label: str, sql: str) -> list[str]:
    if sql.lstrip().startswith(NO_TRANSACTION):
        if len(statements(sql)) > 1:
            return [f"{label}: MIG-NOTX a no-transaction migration must hold exactly one statement"]
    elif any(CONCURRENTLY.search(s) for s in statements(sql)):
        return [f"{label}: MIG-NOTX CONCURRENTLY cannot run in a transaction; start the file with `{NO_TRANSACTION}`"]
    return []


def discover(root: Path) -> Plan:
    plan = Plan()
    base = root / MIGRATIONS
    if not base.is_dir():
        return plan
    where = MIGRATIONS.as_posix()
    for stray in sorted(p for p in base.iterdir() if p.is_file() and p.name not in {"README.md", ".gitkeep"}):
        plan.problems.append(f"{where}/{stray.name}: MIG-NAME migrations live in a context folder")
    for folder in sorted(p for p in base.iterdir() if p.is_dir()):
        context = folder.name
        problems: list[str] = []
        if not CONTEXT.match(context) or RESERVED.match(context):
            problems.append(f"{where}/{context}: MIG-CONTEXT must be a lowercase identifier and not reserved")
        files: dict[tuple[int, str], dict[str, Path]] = {}
        for path in sorted(p for p in folder.iterdir() if p.name != ".gitkeep"):
            match = FILE.match(path.name) if path.is_file() else None
            if not match:
                problems.append(f"{where}/{context}/{path.name}: MIG-NAME expected NNNN_<name>.up.sql or .down.sql")
                continue
            key = (int(match["version"]), match["name"])
            files.setdefault(key, {})[match["direction"]] = path
        versions: dict[int, list[str]] = {}
        for (version, name), pair in files.items():
            versions.setdefault(version, []).append(name)
            for direction in ("up", "down"):
                if direction not in pair:
                    problems.append(f"{where}/{context}/{version:04d}_{name}: MIG-PAIR has no .{direction}.sql")
        for version, names in sorted(versions.items()):
            if len(names) > 1:
                problems.append(f"{where}/{context}/{version:04d}: MIG-DUPLICATE {', '.join(sorted(names))}")
        if sorted(versions) != list(range(1, len(versions) + 1)):
            problems.append(f"{where}/{context}: MIG-GAP versions must run 0001, 0002, ... (found {sorted(versions)})")
        migrations = []
        for (version, name), pair in sorted(files.items()):
            if "up" not in pair or "down" not in pair:
                continue
            raw = pair["up"].read_bytes()
            sql = raw.decode("utf-8", errors="replace")
            transactional = not sql.lstrip().startswith(NO_TRANSACTION)
            if not statements(sql):
                problems.append(f"{where}/{context}/{pair['up'].name}: MIG-EMPTY has no SQL")
            for path in (pair["up"], pair["down"]):
                problems += notx_problems(
                    f"{where}/{context}/{path.name}", path.read_text(encoding="utf-8", errors="replace")
                )
            migrations.append(
                Migration(
                    context, version, name, pair["up"], pair["down"], hashlib.sha256(raw).hexdigest(), transactional
                )
            )
        if problems:
            plan.problems += problems
        elif migrations:
            plan.contexts[context] = migrations
    return plan
