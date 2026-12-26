"""`rex-migrate` (`just migrate`, `just db-reset`): exit codes, output, and the guard rails around reset (#134)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

GOOD = {
    "api/0001_init.up.sql": "CREATE TABLE api.items (id bigint PRIMARY KEY);\n",
    "api/0001_init.down.sql": "DROP TABLE api.items;\n",
}


def tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / "database" / "migrations" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def cli(root: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith("REX_POSTGRES_")}
    return subprocess.run(
        [sys.executable, "-m", "rex_migrations", "--root", str(root), *args],
        capture_output=True,
        text=True,
        env={**clean, **env},
        timeout=120,
        check=False,
    )


def test_check_reports_layout_problems_without_a_database(tmp_path: Path) -> None:
    root = tree(tmp_path, {"api/0001_init.up.sql": "SELECT 1;\n"})
    result = cli(root, {}, "check")
    assert result.returncode == 1
    assert "MIG-PAIR" in result.stdout


def test_check_passes_on_a_good_tree(tmp_path: Path) -> None:
    result = cli(tree(tmp_path, GOOD), {}, "check")
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_layout_problem_stops_up_before_connecting(tmp_path: Path) -> None:
    root = tree(tmp_path, {**GOOD, "api/0003_gap.up.sql": "SELECT 1;\n", "api/0003_gap.down.sql": "SELECT 1;\n"})
    result = cli(root, {"REX_POSTGRES_PASSWORD": "x", "REX_POSTGRES_PORT": "1"}, "up")
    assert result.returncode == 1
    assert "MIG-GAP" in result.stdout and "Traceback" not in result.stderr


def test_missing_settings_are_reported_without_values(tmp_path: Path) -> None:
    result = cli(tree(tmp_path, GOOD), {"REX_POSTGRES_PORT": "not-a-port-s3cr3t"}, "status")
    assert result.returncode == 2
    assert "MIG-SETTINGS" in result.stdout
    assert "s3cr3t" not in result.stdout + result.stderr and "Traceback" not in result.stderr


@pytest.mark.parametrize("host", ["db.example.org", "10.0.0.5", "postgres"])
def test_reset_refuses_anything_but_this_machine(tmp_path: Path, host: str) -> None:
    result = cli(tree(tmp_path, GOOD), {"REX_POSTGRES_HOST": host, "REX_POSTGRES_PASSWORD": "x"}, "reset")
    assert result.returncode == 2
    assert "MIG-RESET" in result.stdout


def test_down_needs_a_context_and_a_target(tmp_path: Path) -> None:
    result = cli(tree(tmp_path, GOOD), {"REX_POSTGRES_PASSWORD": "x"}, "down")
    assert result.returncode == 2


def test_up_status_down_and_reset_on_a_real_database(tmp_path: Path, database: dict[str, str]) -> None:
    root = tree(tmp_path, GOOD)
    up = cli(root, database, "up")
    assert up.returncode == 0, up.stdout + up.stderr
    assert "api 0001_init applied" in up.stdout
    assert "api: 0001" in cli(root, database, "status").stdout
    down = cli(root, database, "down", "--context", "api", "--to", "0")
    assert down.returncode == 0, down.stdout + down.stderr
    assert "api 0001_init rolled back" in down.stdout
    reset = cli(root, database, "reset")
    assert reset.returncode == 0, reset.stdout + reset.stderr
    assert "api: 0001" in cli(root, database, "status").stdout
    password = database["REX_POSTGRES_PASSWORD"]
    for result in (up, down, reset):
        assert password not in result.stdout + result.stderr


def test_a_failing_migration_exits_1_with_its_file(tmp_path: Path, database: dict[str, str]) -> None:
    root = tree(
        tmp_path, {"api/0001_bad.up.sql": "SELECT no_such_function();\n", "api/0001_bad.down.sql": "SELECT 1;\n"}
    )
    result = cli(root, database, "up")
    assert result.returncode == 1
    assert "MIG-FAILED" in result.stdout and "0001_bad.up.sql" in result.stdout


def test_an_unreachable_database_is_a_clear_error(tmp_path: Path) -> None:
    result = cli(tree(tmp_path, GOOD), {"REX_POSTGRES_PASSWORD": "pw-not-shown", "REX_POSTGRES_PORT": "1"}, "status")
    assert result.returncode == 2
    assert "MIG-CONNECT" in result.stdout and "Traceback" not in result.stderr
    assert "pw-not-shown" not in result.stdout + result.stderr


def test_a_wrong_password_is_a_clear_error_that_does_not_echo_it(tmp_path: Path, database: dict[str, str]) -> None:
    # The premise is a password-authenticating server. The external-database test
    # mode (conftest.py) may point at a trust-auth local server, where every
    # password connects; the premise, not the error contract, is what is missing.
    probe = cli(tree(tmp_path, GOOD), {**database, "REX_POSTGRES_PASSWORD": "wrong-pw-not-shown"}, "status")
    if probe.returncode == 0:
        pytest.skip("the configured test server accepts any password (trust auth)")
    result = probe
    assert result.returncode == 2
    assert "MIG-CONNECT" in result.stdout and "Traceback" not in result.stderr
    assert "wrong-pw-not-shown" not in result.stdout + result.stderr
