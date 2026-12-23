"""Red/green tests for scripts/check_migrations.py (#134): the migration layout and the squawk lint, in `just guards`.

Each case builds a small migration tree in a temp folder and runs the real script with the real `.squawk.toml`.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_migrations.py"
CREATE = "CREATE TABLE api.items (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name text NOT NULL);\n"
INIT = {
    "api/0001_init.up.sql": CREATE + "CREATE INDEX items_name ON api.items (name);\n",
    "api/0001_init.down.sql": "DROP TABLE api.items;\n",
}


def run(
    files: dict[str, str] | None, tmp_path: Path, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    args = [sys.executable, str(SCRIPT)]
    if files is not None:
        for rel, text in files.items():
            path = tmp_path / "database" / "migrations" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        args += ["--root", str(tmp_path)]
    return subprocess.run(args, capture_output=True, text=True, timeout=120, check=False, env=env)


def test_the_real_migrations_pass(tmp_path: Path) -> None:
    result = run(None, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_good_tree_passes(tmp_path: Path) -> None:
    result = run(INIT, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 contexts, 2 files" in result.stdout


def test_a_layout_problem_fails(tmp_path: Path) -> None:
    result = run({"api/0001_init.up.sql": CREATE}, tmp_path)
    assert result.returncode == 1
    assert "MIG-PAIR" in result.stdout


@pytest.mark.parametrize(
    ("sql", "rule"),
    [
        ("ALTER TABLE api.items ALTER COLUMN name SET NOT NULL;\n", "adding-not-nullable-field"),
        ("CREATE INDEX items_upper ON api.items (upper(name));\n", "require-concurrent-index-creation"),
        ("ALTER TABLE api.items ADD COLUMN size int;\n", "prefer-bigint-over-int"),
        ("DROP TABLE api.items;\n", "ban-drop-table"),
        ("ALTER TABLE api.items RENAME COLUMN name TO title;\n", "renaming-column"),
    ],
)
def test_an_unsafe_change_to_an_existing_table_fails(tmp_path: Path, sql: str, rule: str) -> None:
    result = run({**INIT, "api/0002_change.up.sql": sql, "api/0002_change.down.sql": "SELECT 1;\n"}, tmp_path)
    assert result.returncode == 1, result.stdout
    assert "MIG-LINT" in result.stdout and rule in result.stdout
    assert "database/migrations/api/0002_change.up.sql" in result.stdout


def test_concurrently_inside_a_transaction_is_caught_before_squawk(tmp_path: Path) -> None:
    files = {
        **INIT,
        "api/0002_c.up.sql": "CREATE INDEX CONCURRENTLY c ON api.items (name);\n",
        "api/0002_c.down.sql": "SELECT 1;\n",
    }
    result = run(files, tmp_path)
    assert result.returncode == 1
    assert "MIG-NOTX" in result.stdout


def test_down_files_may_drop_what_their_up_created(tmp_path: Path) -> None:
    files = {
        **INIT,
        "api/0002_size.up.sql": "ALTER TABLE api.items ADD COLUMN size bigint;\n",
        "api/0002_size.down.sql": "ALTER TABLE api.items DROP COLUMN size;\n",
    }
    result = run(files, tmp_path)
    assert result.returncode == 0, result.stdout


def test_down_files_are_still_linted(tmp_path: Path) -> None:
    files = {**INIT, "api/0002_x.up.sql": "SELECT 1;\n", "api/0002_x.down.sql": "CREATE INDEX i ON api.items (name);\n"}
    result = run(files, tmp_path)
    assert result.returncode == 1
    assert "0002_x.down.sql" in result.stdout and "require-concurrent-index-creation" in result.stdout


def test_a_no_transaction_file_may_build_an_index_concurrently(tmp_path: Path) -> None:
    files = {
        **INIT,
        "api/0002_index.up.sql": "-- rex:no-transaction\nCREATE INDEX CONCURRENTLY IF NOT EXISTS c ON api.items (name);\n",
        "api/0002_index.down.sql": "-- rex:no-transaction\nDROP INDEX CONCURRENTLY IF EXISTS api.c;\n",
    }
    result = run(files, tmp_path)
    assert result.returncode == 0, result.stdout


def test_a_no_transaction_file_must_be_safe_to_rerun(tmp_path: Path) -> None:
    """It cannot be rolled back, so after a failure it is run again: IF [NOT] EXISTS is required."""
    files = {
        **INIT,
        "api/0002_index.up.sql": "-- rex:no-transaction\nCREATE INDEX CONCURRENTLY c ON api.items (name);\n",
        "api/0002_index.down.sql": "-- rex:no-transaction\nDROP INDEX CONCURRENTLY IF EXISTS api.c;\n",
    }
    result = run(files, tmp_path)
    assert result.returncode == 1
    assert "prefer-robust-stmts" in result.stdout


def test_a_missing_squawk_is_an_error_not_a_pass(tmp_path: Path) -> None:
    (tmp_path / "database" / "migrations").mkdir(parents=True)
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path), "--squawk", str(tmp_path / "no-squawk")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 2
    assert "MIG-TOOL" in result.stdout


def test_just_guards_runs_the_migration_guard() -> None:
    assert "uv run python scripts/check_migrations.py" in (REPO / "justfile").read_text(encoding="utf-8")
