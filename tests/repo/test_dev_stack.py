"""Tests for the local dev stack (issue #43): scripts/dev_stack.py and infrastructure/compose/compose.yaml.

The compose file is validated by the tool that reads it, `docker compose config`, which needs the
docker CLI but not a running daemon. `scripts/dev_stack.py` is run as a subprocess; the `docker`
command is replaced by a recording shim, so no containers start here (the real stack is exercised by
tests/integration/test_compose_stack.py).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "dev_stack.py"
COMPOSE = REPO / "infrastructure" / "compose" / "compose.yaml"
SECRET_KEYS = [
    "REX_POSTGRES_PASSWORD",
    "REX_POSTGRES_READONLY_PASSWORD",
    "REX_VALKEY_PASSWORD",
    "REX_S3_ACCESS_KEY",
    "REX_S3_SECRET_KEY",
    "REX_NATS_PASSWORD",
    "REX_GRAFANA_PASSWORD",
]
HAS_DOCKER = shutil.which("docker") is not None
needs_docker = pytest.mark.skipif(
    not HAS_DOCKER and not os.environ.get("CI"), reason="docker CLI is not installed (CI requires it)"
)


def run_script(
    *args: str, root: Path | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SCRIPT), *args]
    if root is not None:
        cmd += ["--root", str(root)]
    return subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **(env or {})}, check=False)


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.lstrip().startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


# --- credentials are generated locally -----------------------------------------------------------


def test_env_creates_a_file_with_every_secret(tmp_path: Path) -> None:
    result = run_script("env", root=tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    values = read_env(tmp_path / ".env")
    assert set(SECRET_KEYS) <= set(values)
    for key in SECRET_KEYS:
        assert len(values[key]) >= 20, f"{key} is too short to be a real credential"
        assert re.fullmatch(r"[A-Za-z0-9_-]+", values[key]), f"{key} must be safe to write in a .env file"


def test_env_file_is_readable_by_the_owner_only(tmp_path: Path) -> None:
    run_script("env", root=tmp_path)
    assert stat.S_IMODE((tmp_path / ".env").stat().st_mode) == 0o600


def test_every_run_generates_different_secrets(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    run_script("env", root=a)
    run_script("env", root=b)
    first, second = read_env(a / ".env"), read_env(b / ".env")
    assert all(first[k] != second[k] for k in SECRET_KEYS)
    assert len({first[k] for k in SECRET_KEYS}) == len(SECRET_KEYS), "each credential must be different"


def test_env_never_prints_a_secret(tmp_path: Path) -> None:
    result = run_script("env", root=tmp_path)
    values = read_env(tmp_path / ".env")
    for key in SECRET_KEYS:
        assert values[key] not in result.stdout + result.stderr


def test_a_second_run_changes_nothing(tmp_path: Path) -> None:
    run_script("env", root=tmp_path)
    before = (tmp_path / ".env").read_bytes()
    result = run_script("env", root=tmp_path)
    assert result.returncode == 0
    assert (tmp_path / ".env").read_bytes() == before


def test_existing_values_comments_and_other_variables_are_kept(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "# mine\nREX_POSTGRES_PASSWORD=keep-this-one\nGITHUB_MCP_TOKEN=abc\nREX_POSTGRES_PORT=25432\n", encoding="utf-8"
    )
    run_script("env", root=tmp_path)
    text = (tmp_path / ".env").read_text(encoding="utf-8")
    values = read_env(tmp_path / ".env")
    assert text.startswith("# mine\n")
    assert values["REX_POSTGRES_PASSWORD"] == "keep-this-one"
    assert values["GITHUB_MCP_TOKEN"] == "abc" and values["REX_POSTGRES_PORT"] == "25432"
    assert set(SECRET_KEYS) <= set(values)


def test_an_empty_value_counts_as_missing(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("REX_VALKEY_PASSWORD=\n", encoding="utf-8")
    run_script("env", root=tmp_path)
    assert len(read_env(tmp_path / ".env")["REX_VALKEY_PASSWORD"]) >= 20


def test_a_file_without_a_trailing_newline_is_handled(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("OTHER=1", encoding="utf-8")
    run_script("env", root=tmp_path)
    assert read_env(tmp_path / ".env")["OTHER"] == "1"


def test_env_refuses_a_symlink_or_directory(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").write_text("", encoding="utf-8")
    (tmp_path / ".env").symlink_to(tmp_path / "elsewhere")
    result = run_script("env", root=tmp_path)
    assert result.returncode == 1
    assert "DEV-ENV" in result.stdout + result.stderr
    assert (tmp_path / "elsewhere").read_text(encoding="utf-8") == ""


def test_env_refuses_a_directory_named_dot_env(tmp_path: Path) -> None:
    (tmp_path / ".env").mkdir()
    result = run_script("env", root=tmp_path)
    assert result.returncode == 1
    assert "Traceback" not in result.stderr


# --- up and down drive docker compose ------------------------------------------------------------


@pytest.fixture
def fake_docker(tmp_path: Path) -> tuple[Path, Path]:
    """A `docker` that records its arguments and succeeds. Returns (bin dir, log file)."""
    bin_dir, log = tmp_path / "bin", tmp_path / "docker.log"
    bin_dir.mkdir()
    shim = bin_dir / "docker"
    shim.write_text(f"#!/bin/sh\necho \"$@\" >> '{log}'\nexit ${{FAKE_DOCKER_EXIT:-0}}\n", encoding="utf-8")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    return bin_dir, log


class Health(BaseHTTPRequestHandler):
    status = 200

    def do_GET(self) -> None:  # noqa: N802 - the name is fixed by http.server
        self.send_response(self.status)
        self.end_headers()

    def log_message(self, *_: object) -> None:
        pass


def health_server(status: int) -> tuple[HTTPServer, int]:
    handler = type("H", (Health,), {"status": status})
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def up_env(bin_dir: Path, port: int, **extra: str) -> dict[str, str]:
    return {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "REX_OTEL_HEALTH_PORT": str(port),
        "REX_OTEL_WAIT_SECONDS": "2",
        **extra,
    }


def test_up_generates_credentials_then_starts_compose_and_waits(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, log = fake_docker
    server, port = health_server(200)
    try:
        result = run_script("up", root=tmp_path, env=up_env(bin_dir, port))
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr
    assert set(SECRET_KEYS) <= set(read_env(tmp_path / ".env"))
    call = log.read_text(encoding="utf-8")
    assert "compose" in call and "--env-file" in call and str(tmp_path / ".env") in call
    assert "infrastructure/compose/compose.yaml" in call
    assert "up" in call and "-d" in call and "--wait" in call


def test_up_prints_the_endpoints_but_no_secret(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, _ = fake_docker
    server, port = health_server(200)
    try:
        result = run_script("up", root=tmp_path, env=up_env(bin_dir, port))
    finally:
        server.shutdown()
    assert "127.0.0.1" in result.stdout
    for value in (read_env(tmp_path / ".env")[k] for k in SECRET_KEYS):
        assert value not in result.stdout + result.stderr


def test_up_fails_when_the_collector_is_not_healthy(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, _ = fake_docker
    server, port = health_server(503)
    try:
        result = run_script("up", root=tmp_path, env=up_env(bin_dir, port))
    finally:
        server.shutdown()
    assert result.returncode == 1
    assert "DEV-STACK" in result.stdout + result.stderr
    assert "otel" in (result.stdout + result.stderr).lower()


def test_up_fails_when_nothing_listens_for_the_collector(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, _ = fake_docker
    result = run_script("up", root=tmp_path, env=up_env(bin_dir, 1))
    assert result.returncode == 1
    assert "DEV-STACK" in result.stdout + result.stderr


def test_up_reports_a_failing_compose(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, _ = fake_docker
    result = run_script("up", root=tmp_path, env=up_env(bin_dir, 1, FAKE_DOCKER_EXIT="3"))
    assert result.returncode == 1
    assert "DEV-STACK" in result.stdout + result.stderr
    assert "Traceback" not in result.stderr


def test_up_without_docker_says_so(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = run_script("up", root=tmp_path, env={"PATH": str(empty)})
    assert result.returncode == 1
    assert "docker" in (result.stdout + result.stderr).lower()
    assert "Traceback" not in result.stderr


def test_down_stops_the_stack_and_keeps_data(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, log = fake_docker
    result = run_script("down", root=tmp_path, env=up_env(bin_dir, 1))
    assert result.returncode == 0, result.stdout + result.stderr
    call = log.read_text(encoding="utf-8")
    assert "down" in call and "--volumes" not in call and "-v" not in call.split()


def test_down_with_volumes_removes_the_data(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, log = fake_docker
    result = run_script("down", "--volumes", root=tmp_path, env=up_env(bin_dir, 1))
    assert result.returncode == 0
    assert "--volumes" in log.read_text(encoding="utf-8")


def test_down_does_not_create_credentials(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, _ = fake_docker
    run_script("down", root=tmp_path, env=up_env(bin_dir, 1))
    assert not (tmp_path / ".env").exists()


# --- the compose file ------------------------------------------------------------------------------


def compose_config(env: dict[str, str] | None) -> subprocess.CompletedProcess[str]:
    full = {k: v for k, v in os.environ.items() if not k.startswith("REX_")}
    full.update(env or {})
    return subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), "config", "--format", "json"],
        capture_output=True,
        text=True,
        env=full,
        check=False,
    )


def rendered() -> dict:
    env = {k: "x" + "A1b2" * 6 for k in SECRET_KEYS}
    result = compose_config(env)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@needs_docker
def test_compose_file_is_valid() -> None:
    assert rendered()["name"] == "rex-dev"


@needs_docker
@pytest.mark.parametrize("missing", SECRET_KEYS)
def test_compose_refuses_to_start_without_a_credential(missing: str) -> None:
    env = {k: "x" + "A1b2" * 6 for k in SECRET_KEYS if k != missing}
    result = compose_config(env)
    assert result.returncode != 0
    assert missing in result.stderr
    assert "just dev-env" in result.stderr


@needs_docker
def test_every_published_port_is_bound_to_localhost() -> None:
    ports = [(name, p) for name, svc in rendered()["services"].items() for p in svc.get("ports", [])]
    assert ports, "the stack should publish its endpoints"
    for name, port in ports:
        assert port.get("host_ip") == "127.0.0.1", f"{name} publishes {port.get('published')} beyond localhost"


@needs_docker
def test_every_image_is_pinned_by_digest() -> None:
    for name, svc in rendered()["services"].items():
        assert re.search(r"@sha256:[0-9a-f]{64}$", svc["image"]), f"{name}: {svc['image']} is not pinned by digest"


@needs_docker
def test_every_service_that_can_have_a_healthcheck_has_one() -> None:
    services = rendered()["services"]
    for name in ("postgres", "valkey", "versitygw", "nats"):
        assert services[name].get("healthcheck", {}).get("test"), f"{name} has no healthcheck"
    # The collector image has no shell, so it is probed from the host by `just up`; that is tested above.
    assert "otel-collector" in services


@needs_docker
def test_object_store_is_the_adr_0007_product_hardened_and_without_optional_servers() -> None:
    """ADR-0007 (#4): Versity S3 Gateway >= v1.11.0, no capabilities, read-only root, no admin or web servers."""
    store = rendered()["services"]["versitygw"]
    image = re.fullmatch(r"versity/versitygw:v(\d+)\.(\d+)\.(\d+)@sha256:[0-9a-f]{64}", store["image"])
    assert image, f"object store image is {store['image']!r}, not a digest-pinned versity/versitygw release"
    assert tuple(int(part) for part in image.groups()) >= (1, 11, 0), "v1.11.0 fixes pre-signed URL retargeting"
    assert store.get("cap_drop") == ["ALL"], "the object store must drop every capability"
    assert store.get("read_only") is True, "the object store's root filesystem must be read-only"
    command = " ".join([*store.get("entrypoint", []), *store.get("command", [])])
    assert "--iam-dir" in command, "file-based IAM (ADR-0007 condition 2)"
    # Without --admin-port the gateway serves its admin API on the S3 port; a Unix socket keeps it off the network.
    assert re.search(r"--admin-port[ =]/tmp/\S+\.sock\b", command), "the admin API must be on a Unix socket only"
    for flag in ("--admin-path-prefix", "--webui", "--website", "--pprof", "--event-", "ldap", "unsafe"):
        assert flag not in command, f"{flag} must stay off (ADR-0007 conditions 2 and 3)"
    environment = store.get("environment") or {}
    assert sorted(environment) == ["ROOT_ACCESS_KEY_ID", "ROOT_SECRET_ACCESS_KEY"], (
        "settings must be visible in the command, not hidden in VGW_* variables"
    )
    assert len(store["ports"]) == 1, "only the S3 port is published"


@needs_docker
def test_broker_is_the_adr_0008_product_on_its_own_config_with_only_the_client_port() -> None:
    """ADR-0008 (#5): NATS >= 2.15.3 with JetStream, REX's own config (the image's default config enables a
    cluster port with a fixed route password), no capabilities, read-only root, only the client port published."""
    broker = rendered()["services"]["nats"]
    image = re.fullmatch(r"nats:(\d+)\.(\d+)\.(\d+)-alpine@sha256:[0-9a-f]{64}", broker["image"])
    assert image, f"broker image is {broker['image']!r}, not a digest-pinned nats release"
    assert tuple(int(part) for part in image.groups()) >= (2, 15, 3), "2.15.3 fixes every advisory of the past year"
    assert broker.get("cap_drop") == ["ALL"], "the broker must drop every capability"
    assert broker.get("read_only") is True, "the broker's root filesystem must be read-only"
    assert broker.get("command") == ["nats-server", "--config", "/etc/rex/nats.conf"], "REX's config, never the default"
    assert [p["target"] for p in broker["ports"]] == [4222], "only the client port; monitoring stays inside"
    config = (REPO / "infrastructure" / "compose" / "nats" / "nats.conf").read_text(encoding="utf-8")
    assert re.search(r"(?m)^jetstream\s*\{", config), "JetStream must be on"
    assert re.search(r"(?m)^http:\s*127\.0\.0\.1:8222\s*$", config), "monitoring listens inside the container only"
    for listener in (  # with the parser's aliases (leaf, ws, auth_hook) and include, which could pull any of them in
        "cluster",
        "gateway",
        "leaf",
        "mqtt",
        "websocket",
        "ws",
        "no_auth_user",
        "auth_callout",
        "auth_hook",
        "include",
    ):
        assert not re.search(rf"(?m)^\s*{listener}\b", config), f"{listener} must stay off (ADR-0008)"
    assert "password: $NATS_PASSWORD" in config, "the password comes from the environment, never the file"


@needs_docker
def test_no_service_is_privileged_or_reaches_the_host() -> None:
    for name, svc in rendered()["services"].items():
        assert not svc.get("privileged"), name
        assert svc.get("network_mode") != "host", name
        assert "no-new-privileges:true" in svc.get("security_opt", []), f"{name} may gain privileges"
        for volume in svc.get("volumes", []):
            assert "docker.sock" not in str(volume.get("source", "")), name


def test_no_secret_is_written_in_the_compose_file() -> None:
    document = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    secret_name = re.compile(r"PASSWORD|SECRET|TOKEN|ACCESS_KEY|PRIVATE", re.IGNORECASE)
    for name, svc in document["services"].items():
        for key, value in (svc.get("environment") or {}).items():
            if secret_name.search(key):
                assert str(value).startswith("${"), f"{name}.{key} must come from the environment, not the file"


def test_every_variable_the_compose_file_reads_is_listed_in_env_example() -> None:
    used = set(
        re.findall(r"(?<!\$)\$\{([A-Z][A-Z0-9_]*)", COMPOSE.read_text(encoding="utf-8"))
    )  # $${X} is the container's own variable
    listed = {
        line.split("=", 1)[0]
        for line in (REPO / ".env.example").read_text(encoding="utf-8").splitlines()
        if "=" in line
    }
    assert used, "the compose file should read its settings from the environment"
    assert used <= listed, f"add to .env.example: {sorted(used - listed)}"


# --- the read-only role the dev Postgres MCP server connects as (issue #122) ----------------------


def recording_docker_shim(tmp_path: Path, fail_exec: bool = False) -> tuple[Path, Path, Path]:
    """A `docker` that records argv AND stdin, and optionally fails `compose exec` calls."""
    bin_dir, log, stdin_log = tmp_path / "bin", tmp_path / "docker.log", tmp_path / "stdin.log"
    bin_dir.mkdir()
    exit_expr = "1" if fail_exec else "0"
    shim = bin_dir / "docker"
    shim.write_text(
        "#!/bin/sh\n"
        f"echo \"$@\" >> '{log}'\n"
        f"case \"$*\" in *exec*) cat >> '{stdin_log}'; exit {exit_expr};; esac\n"
        "exit 0\n",
        encoding="utf-8",
    )
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    return bin_dir, log, stdin_log


def test_up_provisions_the_select_only_role_through_psql_stdin(tmp_path: Path, fake_docker: tuple[Path, Path]) -> None:
    bin_dir, log = fake_docker
    server, port = health_server(200)
    try:
        result = run_script("up", root=tmp_path, env=up_env(bin_dir, port))
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr
    call = log.read_text(encoding="utf-8")
    assert "exec" in call and "-T" in call and "psql" in call
    values = read_env(tmp_path / ".env")
    # The password travels on stdin, never in the command line the shim records.
    assert values["REX_POSTGRES_READONLY_PASSWORD"] not in call


def test_up_the_role_sql_is_idempotent_and_grants_only_select(tmp_path: Path) -> None:
    bin_dir, log, stdin_log = recording_docker_shim(tmp_path)
    server, port = health_server(200)
    try:
        result = run_script("up", root=tmp_path, env=up_env(bin_dir, port))
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr
    sql = stdin_log.read_text(encoding="utf-8")
    assert "CREATE ROLE rex_readonly LOGIN" in sql
    assert "ALTER ROLE rex_readonly WITH LOGIN PASSWORD" in sql
    assert read_env(tmp_path / ".env")["REX_POSTGRES_READONLY_PASSWORD"] in sql
    assert "GRANT SELECT ON ALL TABLES IN SCHEMA public TO rex_readonly" in sql
    assert "ALTER DEFAULT PRIVILEGES" in sql and "GRANT SELECT ON TABLES" in sql
    for write in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "CREATE TABLE", "DROP"):
        assert write not in sql, f"the role must not be granted {write}"
    assert "GRANT CONNECT ON DATABASE rex TO rex_readonly" in sql


def test_a_failing_role_provision_fails_the_up(tmp_path: Path) -> None:
    bin_dir, log, stdin_log = recording_docker_shim(tmp_path, fail_exec=True)
    server, port = health_server(200)
    try:
        result = run_script("up", root=tmp_path, env=up_env(bin_dir, port))
    finally:
        server.shutdown()
    assert result.returncode == 1
    assert "DEV-ROLE" in result.stderr and "Traceback" not in result.stderr


def test_a_postgres_less_up_never_provisions_the_role(tmp_path: Path) -> None:
    bin_dir, log, stdin_log = recording_docker_shim(tmp_path)
    server, port = health_server(200)
    try:
        result = run_script("up", "--services", "nats", root=tmp_path, env=up_env(bin_dir, port))
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "exec" not in log.read_text(encoding="utf-8")
