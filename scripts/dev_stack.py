#!/usr/bin/env python3
"""Local dev stack helper for REX (issue #43). Standard library only.

  env     create or complete the git-ignored `.env` with random local credentials
  up      `env`, then start the Docker Compose stack and wait until it is healthy
  down    stop the stack (data is kept); `--volumes` also deletes the data

Credentials are generated on this machine, written only to `.env` (mode 0600), never printed, never
committed. Existing values, comments and other variables in `.env` are kept.

  DEV-ENV    `.env` is a symlink, a directory or unwritable
  DEV-STACK  docker is missing, compose failed, or the OpenTelemetry collector never became healthy

The collector image contains no shell, so Compose cannot health-check it from inside; `up` probes its
health endpoint from the host instead.

Run: python3 scripts/dev_stack.py {env,up,down} [--root DIR] [--volumes]
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

COMPOSE_FILE = "infrastructure/compose/compose.yaml"
# Identity names are fixed values, not secrets: they land in .env so every consumer
# (compose, the walking-skeleton fixture) reads the same single source of truth.
SECRETS: dict[str, Callable[[], str]] = {
    "REX_POSTGRES_USER": lambda: "rex",
    "REX_POSTGRES_DB": lambda: "rex",
    "REX_POSTGRES_PASSWORD": lambda: secrets.token_urlsafe(24),
    # The read-only role the dev Postgres MCP server connects as (issue #122): SELECT only.
    "REX_POSTGRES_READONLY_USER": lambda: "rex_readonly",
    "REX_POSTGRES_READONLY_PASSWORD": lambda: secrets.token_urlsafe(24),
    "REX_VALKEY_PASSWORD": lambda: secrets.token_urlsafe(24),
    "REX_S3_ACCESS_KEY": lambda: secrets.token_hex(10),
    "REX_S3_SECRET_KEY": lambda: secrets.token_urlsafe(30),
    # Per-service broker credentials (issue #267): the NATS config declares rex-api /
    # rex-scheduler / rex-worker users with least-privilege permissions; each value must
    # start with a letter because the NATS config reads $VARs as values.
    "REX_NATS_PASSWORD": lambda: "n" + secrets.token_hex(24),
    "REX_NATS_PASSWORD_API": lambda: "n" + secrets.token_hex(24),
    "REX_NATS_PASSWORD_SCHEDULER": lambda: "n" + secrets.token_hex(24),
    "REX_NATS_PASSWORD_WORKER": lambda: "n" + secrets.token_hex(24),
    "REX_GRAFANA_PASSWORD": lambda: secrets.token_urlsafe(24),  # issue #96: Grafana admin password
}
DEFAULT_PORTS = {
    "REX_POSTGRES_PORT": "15432",
    "REX_VALKEY_PORT": "16379",
    "REX_S3_PORT": "18333",
    "REX_NATS_PORT": "14222",
    "REX_OTLP_GRPC_PORT": "4317",
    "REX_OTLP_HTTP_PORT": "4318",
    "REX_OTEL_HEALTH_PORT": "13133",
}


class DevStackError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")


def parse_env(text: str) -> dict[str, tuple[int, str]]:
    """KEY -> (line index, value) for every KEY=value line."""
    found: dict[str, tuple[int, str]] = {}
    for index, line in enumerate(text.splitlines()):
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key, value = stripped.split("=", 1)
            found[key.strip()] = (index, value.strip())
    return found


def env_path(root: Path) -> Path:
    path = root / ".env"
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise DevStackError("DEV-ENV", f"{path} must be a regular file, not a symlink or directory")
    return path


def ensure_env(root: Path) -> list[str]:
    """Add every missing or empty credential to `.env`. Returns the names added, never the values."""
    path = env_path(root)
    try:
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        lines = text.splitlines()
        present = parse_env(text)
        added: list[str] = []
        for key, make in SECRETS.items():
            if key not in present:
                lines.append(f"{key}={make()}")
                added.append(key)
            elif not present[key][1]:
                lines[present[key][0]] = f"{key}={make()}"
                added.append(key)
        if added:
            fd, tmp = tempfile.mkstemp(prefix=".env.", dir=root)  # created with mode 0600
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write("\n".join(lines) + "\n")
                os.replace(tmp, path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        if path.exists() and path.stat().st_mode & 0o077:
            path.chmod(0o600)
    except OSError as exc:
        raise DevStackError("DEV-ENV", f"cannot write {path}: {exc.strerror}") from exc
    return added


def setting(root: Path, name: str, default: str) -> str:
    """A setting from the process environment, then `.env`, then the default."""
    if os.environ.get(name):
        return os.environ[name]
    path = root / ".env"
    if path.is_file() and not path.is_symlink():
        value = parse_env(path.read_text(encoding="utf-8")).get(name, (0, ""))[1]
        if value:
            return value
    return default


def compose(root: Path, *args: str) -> None:
    docker = shutil.which("docker")
    if docker is None:
        raise DevStackError(
            "DEV-STACK",
            "docker is not installed or not on PATH; install Docker Desktop or Docker Engine with the compose plugin",
        )
    command = [docker, "compose"]
    env = dict(os.environ)
    env_file = root / ".env"
    if env_file.is_file():
        command += ["--env-file", str(env_file)]
    else:  # `down` still interpolates the file; the placeholders are not credentials and are never used
        env.update({key: "unused" for key in SECRETS})
    command += ["-f", str(root / COMPOSE_FILE), *args]
    try:
        result = subprocess.run(command, env=env, check=False)
    except OSError as exc:
        raise DevStackError("DEV-STACK", f"could not run docker: {exc.strerror}") from exc
    if result.returncode != 0:
        raise DevStackError("DEV-STACK", f"docker compose {args[0]} failed with exit code {result.returncode}")


def wait_for_collector(root: Path) -> None:
    port = setting(root, "REX_OTEL_HEALTH_PORT", DEFAULT_PORTS["REX_OTEL_HEALTH_PORT"])
    seconds = int(setting(root, "REX_OTEL_WAIT_SECONDS", "30"))
    url = f"http://127.0.0.1:{port}/"
    deadline = time.monotonic() + seconds
    while True:
        try:
            with urllib.request.urlopen(url, timeout=3) as response:  # noqa: S310 - a fixed http://127.0.0.1 URL
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        if time.monotonic() >= deadline:
            raise DevStackError("DEV-STACK", f"the otel-collector did not report healthy at {url} within {seconds} s")
        time.sleep(1)


READONLY_ROLE = "rex_readonly"


def readonly_role_sql(root: Path) -> str:
    """The idempotent SQL that creates or re-pins the SELECT-only role (issue #122).

    The password travels on stdin to `psql` inside the postgres container, never on a command
    line; the role name, user and database come from .env like every other identity.
    """
    password = setting(root, "REX_POSTGRES_READONLY_PASSWORD", "")
    if not password:
        raise DevStackError("DEV-ROLE", "REX_POSTGRES_READONLY_PASSWORD is missing; run `just dev-env`")
    user, database = setting(root, "REX_POSTGRES_USER", "rex"), setting(root, "REX_POSTGRES_DB", "rex")
    return f"""-- the dev Postgres MCP server connects as this role (issue #122); SELECT only
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{READONLY_ROLE}') THEN
        CREATE ROLE {READONLY_ROLE} LOGIN;
    END IF;
END
$$;
ALTER ROLE {READONLY_ROLE} WITH LOGIN PASSWORD '{password}';
GRANT CONNECT ON DATABASE {database} TO {READONLY_ROLE};
GRANT USAGE ON SCHEMA public TO {READONLY_ROLE};
GRANT SELECT ON ALL TABLES IN SCHEMA public TO {READONLY_ROLE};
ALTER DEFAULT PRIVILEGES FOR ROLE {user} IN SCHEMA public GRANT SELECT ON TABLES TO {READONLY_ROLE};"""


def provision_readonly_role(root: Path, services: list[str]) -> None:
    """Apply `readonly_role_sql` through the postgres container's psql (compose --wait passed)."""
    if services and "postgres" not in services:
        return
    compose_args = [
        "exec",
        "-T",
        "postgres",
        "psql",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        setting(root, "REX_POSTGRES_USER", "rex"),
        "-d",
        setting(root, "REX_POSTGRES_DB", "rex"),
    ]
    docker = shutil.which("docker")
    if docker is None:
        raise DevStackError(
            "DEV-STACK",
            "docker is not installed or not on PATH; install Docker Desktop or Docker Engine with the compose plugin",
        )
    command = [docker, "compose", "--env-file", str(root / ".env"), "-f", str(root / COMPOSE_FILE), *compose_args]
    try:
        result = subprocess.run(command, input=readonly_role_sql(root), capture_output=True, text=True, check=False)
    except OSError as exc:
        raise DevStackError("DEV-ROLE", f"could not run docker: {exc.strerror}") from exc
    if result.returncode != 0:
        detail = (
            (result.stderr.strip() or result.stdout.strip()).splitlines()[-1]
            if (result.stderr.strip() or result.stdout.strip())
            else ""
        )
        raise DevStackError("DEV-ROLE", f"creating the read-only role failed: {detail}")


def endpoints(root: Path) -> str:
    port = {name: setting(root, name, default) for name, default in DEFAULT_PORTS.items()}
    user, db = setting(root, "REX_POSTGRES_USER", "rex"), setting(root, "REX_POSTGRES_DB", "rex")
    return "\n".join(
        [
            "REX dev stack is up. Everything listens on 127.0.0.1 only.",
            f"  postgres (pgvector)  127.0.0.1:{port['REX_POSTGRES_PORT']}  database {db}, user {user}",
            f"  valkey               127.0.0.1:{port['REX_VALKEY_PORT']}",
            f"  s3 (versitygw)       http://127.0.0.1:{port['REX_S3_PORT']}",
            f"  nats (jetstream)     nats://127.0.0.1:{port['REX_NATS_PORT']}  users rex (operator) + rex-api / rex-scheduler / rex-worker (least privilege, #267)",
            f"  otlp                 grpc 127.0.0.1:{port['REX_OTLP_GRPC_PORT']}, http 127.0.0.1:{port['REX_OTLP_HTTP_PORT']}",
            "Credentials are in .env (git-ignored). Stop with `just down`; delete the data with `just reset`.",
        ]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX local dev stack")
    parser.add_argument("command", choices=["env", "up", "down"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--volumes", action="store_true", help="with `down`: also delete the data volumes")
    parser.add_argument(
        "--services", nargs="*", default=None, help="with `up`: start only these services (default: all)"
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.command == "env":
            added = ensure_env(root)
            print("added: " + ", ".join(added) if added else ".env already has every credential")
        elif args.command == "up":
            ensure_env(root)
            services = args.services or []
            compose(root, "up", "--detach", "--wait", "--wait-timeout", "180", *services)
            wait_for_collector(root)
            provision_readonly_role(root, services)
            print(endpoints(root))
        else:
            compose(root, "down", *(["--volumes"] if args.volumes else []))
            print("REX dev stack stopped" + (" and its data deleted." if args.volumes else ". Data is kept."))
    except DevStackError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
