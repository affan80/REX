"""Postgres is reported healthy only once the real server accepts connections (#134 PR 3).

On first start the Postgres image runs a temporary server that listens only on the Unix socket while it runs the
init scripts, then restarts. A socket-based `pg_isready` passes against that temporary server, so
`docker compose up --wait` returned while Postgres was about to restart: the migrations and stack tests then failed
under parallel load with "connection to server on socket ... failed". A slow init script widens that window so the
test fails every time with the old healthcheck. Runs only when REX_STACK_TESTS=1.
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(
    os.environ.get("REX_STACK_TESTS") != "1", reason="set REX_STACK_TESTS=1 to start a real Postgres"
)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_postgres_is_healthy_only_after_its_init_scripts_finish(tmp_path: Path) -> None:
    shutil.copytree(REPO / "infrastructure" / "compose", tmp_path / "infrastructure" / "compose")
    slow = tmp_path / "infrastructure" / "compose" / "postgres" / "init" / "99-slow.sh"
    slow.write_text("#!/bin/sh\nsleep 15\n", encoding="utf-8")
    slow.chmod(0o755)
    env = {
        **os.environ,
        "COMPOSE_PROJECT_NAME": f"rex-ready-{secrets.token_hex(4)}",
        "REX_POSTGRES_PORT": str(free_port()),
    }
    made = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "dev_stack.py"), "env", "--root", str(tmp_path)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert made.returncode == 0, made.stdout + made.stderr
    compose = [
        "docker",
        "compose",
        "--env-file",
        str(tmp_path / ".env"),
        "-f",
        str(tmp_path / "infrastructure/compose/compose.yaml"),
    ]
    try:
        up = subprocess.run(
            [*compose, "up", "--detach", "--wait", "postgres"], capture_output=True, text=True, env=env, check=False
        )
        assert up.returncode == 0, up.stdout + up.stderr
        query = 'psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "select 1"'
        ready = subprocess.run(
            [*compose, "exec", "-T", "postgres", "sh", "-c", query],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert ready.returncode == 0 and ready.stdout.strip() == "1", ready.stdout + ready.stderr
    finally:
        subprocess.run([*compose, "down", "--volumes"], capture_output=True, env=env, check=False)
