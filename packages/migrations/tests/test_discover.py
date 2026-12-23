"""Reading the migration tree: `database/migrations/<context>/NNNN_<name>.up.sql` and `.down.sql` (#134).

No database here: these tests cover the layout rules the runner and `scripts/check_migrations.py` share.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from rex_migrations import discover


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / "database" / "migrations" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def pair(context: str, version: int, name: str = "step", up: str = "SELECT 1;\n") -> dict[str, str]:
    stem = f"{context}/{version:04d}_{name}"
    return {f"{stem}.up.sql": up, f"{stem}.down.sql": "SELECT 1;\n"}


def codes(problems: list[str]) -> set[str]:
    return {p.split(" ", 2)[1] for p in problems}


def test_an_empty_tree_is_fine(tmp_path: Path) -> None:
    plan = discover(tmp_path)
    assert plan.contexts == {} and plan.problems == []


def test_migrations_are_grouped_by_context_in_version_order(tmp_path: Path) -> None:
    root = write(tmp_path, {**pair("api", 2, "add_size"), **pair("api", 1, "init"), **pair("scheduler", 1)})
    plan = discover(root)
    assert plan.problems == []
    assert sorted(plan.contexts) == ["api", "scheduler"]
    assert [(m.version, m.name) for m in plan.contexts["api"]] == [(1, "init"), (2, "add_size")]
    first = plan.contexts["api"][0]
    assert first.up.name == "0001_init.up.sql" and first.down.name == "0001_init.down.sql"
    assert first.transactional is True


def test_the_checksum_follows_the_up_file(tmp_path: Path) -> None:
    root = write(tmp_path, pair("api", 1))
    before = discover(root).contexts["api"][0].checksum
    (root / "database/migrations/api/0001_step.up.sql").write_text("SELECT 2;\n", encoding="utf-8")
    assert discover(root).contexts["api"][0].checksum != before
    assert len(before) == 64


def test_a_no_transaction_header_is_read(tmp_path: Path) -> None:
    up = "-- rex:no-transaction\nCREATE INDEX CONCURRENTLY items_name ON api.items (name);\n"
    plan = discover(write(tmp_path, pair("api", 1, up=up)))
    assert plan.contexts["api"][0].transactional is False


@pytest.mark.parametrize(
    ("files", "code"),
    [
        ({"api/0001_init.up.sql": "SELECT 1;"}, "MIG-PAIR"),
        ({"api/0001_init.down.sql": "SELECT 1;"}, "MIG-PAIR"),
        ({**pair("api", 1), **pair("api", 3)}, "MIG-GAP"),
        ({**pair("api", 2)}, "MIG-GAP"),
        ({**pair("api", 1, "a"), **pair("api", 1, "b")}, "MIG-DUPLICATE"),
        ({"api/1_init.up.sql": "", "api/1_init.down.sql": ""}, "MIG-NAME"),
        ({"api/0001_Init.up.sql": "", "api/0001_Init.down.sql": ""}, "MIG-NAME"),
        ({"api/0001_init.sql": ""}, "MIG-NAME"),
        ({"api/notes.txt": ""}, "MIG-NAME"),
        ({**pair("Api", 1)}, "MIG-CONTEXT"),
        ({**pair("public", 1)}, "MIG-CONTEXT"),
        ({**pair("pg_stuff", 1)}, "MIG-CONTEXT"),
        ({**pair("api", 1, up="")}, "MIG-EMPTY"),
        (
            {**pair("api", 1, up="-- rex:no-transaction\nCREATE INDEX a ON b (c);\nCREATE INDEX d ON e (f);\n")},
            "MIG-NOTX",
        ),
        ({"stray.sql": ""}, "MIG-NAME"),
        ({**pair("api", 1, up="CREATE INDEX CONCURRENTLY a ON api.b (c);\n")}, "MIG-NOTX"),
        (
            {"api/0001_x.up.sql": "SELECT 1;\n", "api/0001_x.down.sql": "DROP INDEX CONCURRENTLY api.a;\n"},
            "MIG-NOTX",
        ),
    ],
)
def test_layout_problems_are_reported(tmp_path: Path, files: dict[str, str], code: str) -> None:
    plan = discover(write(tmp_path, files))
    assert code in codes(plan.problems), plan.problems
    assert all(p.startswith("database/migrations/") for p in plan.problems)


def test_a_context_with_problems_is_not_planned(tmp_path: Path) -> None:
    plan = discover(write(tmp_path, {**pair("api", 1), **pair("api", 3), **pair("scheduler", 1)}))
    assert "api" not in plan.contexts and "scheduler" in plan.contexts
