"""Integration test of the real local dev stack (issue #43).

Starts the actual containers with `scripts/dev_stack.py up` under a throwaway project name, on free
local ports and with freshly generated credentials, and checks what the issue promises: healthy
services, authentication on, nothing reachable beyond localhost, credentials only in the
git-ignored .env, and data that survives `down`. It pulls images and binds ports, so it only runs
when REX_STACK_TESTS=1 is set (the CI job for it arrives with #29).
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "dev_stack.py"
pytestmark = pytest.mark.skipif(
    os.environ.get("REX_STACK_TESTS") != "1", reason="set REX_STACK_TESTS=1 to start the real dev stack"
)
PORT_NAMES = [
    "REX_POSTGRES_PORT",
    "REX_VALKEY_PORT",
    "REX_S3_PORT",
    "REX_NATS_PORT",
    "REX_OTLP_GRPC_PORT",
    "REX_OTLP_HTTP_PORT",
    "REX_OTEL_HEALTH_PORT",
]


def free_port() -> int:
    """Choose a free localhost port outside Linux's ephemeral outbound range.

    Docker binds the port after this socket closes. Using port 0 can select an
    ephemeral port that an outbound connection claims before Docker publishes
    the container, making parallel CI runs intermittently fail with EADDRINUSE.
    """
    for _ in range(100):
        port = secrets.randbelow(10_000) + 20_000
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("could not find an available localhost test port")


class Stack:
    def __init__(self, root: Path, project: str, ports: dict[str, int]) -> None:
        self.root, self.project, self.ports = root, project, ports
        self.env = {**os.environ, "COMPOSE_PROJECT_NAME": project, **{k: str(v) for k, v in ports.items()}}

    def script(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args, "--root", str(self.root)],
            capture_output=True,
            text=True,
            env=self.env,
            check=False,
        )

    def exec(self, service: str, *command: str) -> subprocess.CompletedProcess[str]:
        base = [
            "docker",
            "compose",
            "--env-file",
            str(self.root / ".env"),
            "-f",
            str(self.root / "infrastructure/compose/compose.yaml"),
        ]
        return subprocess.run(
            [*base, "exec", "-T", service, *command], capture_output=True, text=True, env=self.env, check=False
        )

    def credentials(self) -> dict[str, str]:
        pairs = (
            line.split("=", 1) for line in (self.root / ".env").read_text(encoding="utf-8").splitlines() if "=" in line
        )
        return {key: value for key, value in pairs}


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stack]:
    root = tmp_path_factory.mktemp("stack")
    shutil.copytree(REPO / "infrastructure" / "compose", root / "infrastructure" / "compose")
    current = Stack(root, f"rex-test-{secrets.token_hex(4)}", {name: free_port() for name in PORT_NAMES})
    # Start only the services this test exercises (issue #96: observability services are heavy
    # and not tested here; they have their own config validation tests).
    result = current.script("up", "--services", "postgres", "valkey", "versitygw", "nats", "otel-collector")
    try:
        assert result.returncode == 0, result.stdout + result.stderr
        yield current
    finally:
        current.script("down", "--volumes")


def test_postgres_has_the_pgvector_extension(stack: Stack) -> None:
    out = stack.exec(
        "postgres", "sh", "-c", 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "select extname from pg_extension"'
    )
    assert out.returncode == 0, out.stderr
    assert "vector" in out.stdout.split()


def test_postgres_requires_the_password_from_other_containers_and_the_host(stack: Stack) -> None:
    """Connect over the container network (host `postgres`), as any other service or the published port would.
    The image trusts only loopback inside its own container."""
    wrong = stack.exec(
        "postgres",
        "sh",
        "-c",
        'PGPASSWORD=wrong psql -h postgres -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "select 1"',
    )
    assert wrong.returncode != 0
    assert "authentication failed" in wrong.stderr
    right = stack.exec(
        "postgres",
        "sh",
        "-c",
        'PGPASSWORD="$POSTGRES_PASSWORD" psql -h postgres -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "select 1"',
    )
    assert right.stdout.strip() == "1"


# --- NATS JetStream over its text protocol, from the standard library ---------------------------------------


class Nats:
    """A minimal NATS client: CONNECT, PING, and request/reply on one inbox."""

    def __init__(self, stack: Stack, user: str | None = None, password: str | None = None) -> None:
        self.sock = socket.create_connection(("127.0.0.1", stack.ports["REX_NATS_PORT"]), timeout=10)
        self.buffer = b""
        assert self.line().startswith(b"INFO "), "a NATS server greets with INFO"
        options: dict[str, object] = {"verbose": False, "pedantic": False, "protocol": 1, "headers": True}
        if user is not None:
            options |= {"user": user, "pass": password}
        self.sock.sendall(b"CONNECT " + json.dumps(options).encode() + b"\r\nPING\r\n")
        self.reply = self.line()  # PONG, or -ERR 'Authorization Violation'

    def line(self) -> bytes:
        while b"\r\n" not in self.buffer:
            chunk = self.sock.recv(65536)
            if not chunk:
                return b""
            self.buffer += chunk
        line, self.buffer = self.buffer.split(b"\r\n", 1)
        return line

    def request(self, subject: str, payload: bytes = b"") -> dict:
        self.sock.sendall(
            b"SUB _INBOX.rex 1\r\nPUB " + subject.encode() + b" _INBOX.rex %d\r\n" % len(payload) + payload + b"\r\n"
        )
        while True:
            line = self.line()
            if line.startswith(b"MSG ") or line.startswith(b"HMSG "):
                size = int(line.split()[-1])
                while len(self.buffer) < size + 2:
                    self.buffer += self.sock.recv(65536)
                body, self.buffer = self.buffer[:size], self.buffer[size + 2 :]
                self.sock.sendall(b"UNSUB 1\r\n")
                return json.loads(body.split(b"\r\n\r\n", 1)[-1])  # HMSG carries headers before the body
            # The server may send INFO again at any time (for example after authentication); it is not a reply.
            assert line in (b"PING", b"PONG", b"+OK") or line.startswith(b"INFO "), line
            if line == b"PING":
                self.sock.sendall(b"PONG\r\n")

    def close(self) -> None:
        self.sock.close()


def nats_as_rex(stack: Stack) -> Nats:
    client = Nats(stack, "rex", stack.credentials()["REX_NATS_PASSWORD"])
    assert client.reply == b"PONG", client.reply
    return client


def test_nats_refuses_anonymous_and_wrong_credentials(stack: Stack) -> None:
    for user, password in ((None, None), ("rex", "not-the-password")):
        client = Nats(stack, user, password)
        assert b"Authorization Violation" in client.reply, client.reply
        client.close()


def test_nats_has_jetstream_enabled_for_the_rex_account(stack: Stack) -> None:
    """File storage itself is proven by the persistence test below, which stores and re-reads a message."""
    client = nats_as_rex(stack)
    info = client.request("$JS.API.INFO")
    client.close()
    assert "error" not in info, info
    # -1 is "no account limit" (bounded by the server's max_file_store); 0 would mean no file storage at all.
    assert info["limits"]["max_storage"] != 0, "JetStream must have file storage"


def test_nats_reports_healthy_with_jetstream_from_inside_the_container(stack: Stack) -> None:
    """Monitoring listens on 127.0.0.1 inside the container only; its port is not published (unit-tested)."""
    health = stack.exec("nats", "wget", "-qO-", "http://127.0.0.1:8222/healthz?js-enabled-only=true")
    assert health.returncode == 0 and '"ok"' in health.stdout, health.stdout + health.stderr


def test_valkey_requires_its_password(stack: Stack) -> None:
    anonymous = stack.exec("valkey", "valkey-cli", "ping")
    assert "NOAUTH" in anonymous.stdout + anonymous.stderr
    authed = stack.exec("valkey", "sh", "-c", 'VALKEYCLI_AUTH="$VALKEY_PASSWORD" valkey-cli ping')
    assert authed.stdout.strip() == "PONG"


# --- S3 with AWS Signature Version 4, from the standard library --------------------------------------


def s3_request(
    stack: Stack, method: str, path: str, body: bytes = b"", access: str | None = None, secret: str | None = None
) -> tuple[int, bytes]:
    host = f"127.0.0.1:{stack.ports['REX_S3_PORT']}"
    headers = {"Host": host}
    if access and secret:
        now = datetime.datetime.now(datetime.UTC)
        amz_date, date = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body).hexdigest()
        signed = "host;x-amz-content-sha256;x-amz-date"
        canonical = f"{method}\n{path}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n\n{signed}\n{payload_hash}"
        scope = f"{date}/us-east-1/s3/aws4_request"
        to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
        key = f"AWS4{secret}".encode()
        for part in (date, "us-east-1", "s3", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        headers.update(
            {
                "x-amz-date": amz_date,
                "x-amz-content-sha256": payload_hash,
                "Authorization": f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={signature}",
            }
        )
    request = urllib.request.Request(f"http://{host}{path}", data=body or None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def test_s3_refuses_anonymous_and_wrong_credentials(stack: Stack) -> None:
    creds = stack.credentials()
    assert s3_request(stack, "GET", "/")[0] == 403
    assert s3_request(stack, "GET", "/", access=creds["REX_S3_ACCESS_KEY"], secret="not-the-secret")[0] == 403


def test_s3_stores_and_returns_an_object_with_the_generated_credentials(stack: Stack) -> None:
    creds = stack.credentials()
    access, secret = creds["REX_S3_ACCESS_KEY"], creds["REX_S3_SECRET_KEY"]
    assert s3_request(stack, "PUT", "/rex-test", access=access, secret=secret)[0] == 200
    assert s3_request(stack, "PUT", "/rex-test/hello.txt", b"hello rex", access, secret)[0] == 200
    status, body = s3_request(stack, "GET", "/rex-test/hello.txt", access=access, secret=secret)
    assert (status, body) == (200, b"hello rex")


def test_s3_port_serves_s3_only_and_the_admin_api_is_on_a_socket(stack: Stack) -> None:
    """ADR-0007: without --admin-port the gateway serves its admin API on the S3 port ("Admin/S3 service")."""
    base = ["docker", "compose", "--env-file", str(stack.root / ".env"), "-f"]
    logs = subprocess.run(
        [*base, str(stack.root / "infrastructure/compose/compose.yaml"), "logs", "--no-color", "versitygw"],
        capture_output=True,
        text=True,
        env=stack.env,
        check=False,
    ).stdout
    assert "S3 service listening on" in logs
    assert "Admin/S3 service" not in logs
    assert stack.exec("versitygw", "test", "-S", "/tmp/vgw-admin.sock").returncode == 0


def test_the_collector_is_healthy_and_accepts_otlp(stack: Stack) -> None:
    with urllib.request.urlopen(f"http://127.0.0.1:{stack.ports['REX_OTEL_HEALTH_PORT']}/", timeout=5) as health:
        assert health.status == 200
    request = urllib.request.Request(
        f"http://127.0.0.1:{stack.ports['REX_OTLP_HTTP_PORT']}/v1/traces",
        data=json.dumps({"resourceSpans": []}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.status == 200


def lan_address() -> str | None:
    """This machine's address on the network, if it has one."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 9))  # a documentation address: nothing is sent
            address = sock.getsockname()[0]
        except OSError:
            return None
    return None if address.startswith("127.") else address


@pytest.mark.skipif(lan_address() is None, reason="this machine has no network address to test with")
@pytest.mark.parametrize("port_name", PORT_NAMES)
def test_nothing_is_reachable_beyond_localhost(stack: Stack, port_name: str) -> None:
    address = lan_address()
    assert address is not None
    with pytest.raises(OSError), socket.create_connection((address, stack.ports[port_name]), timeout=3):
        pass


def test_credentials_are_only_in_the_git_ignored_env_file(stack: Stack) -> None:
    secrets_in_env = [
        v
        for k, v in stack.credentials().items()
        if k in {"REX_POSTGRES_PASSWORD", "REX_VALKEY_PASSWORD", "REX_S3_SECRET_KEY", "REX_NATS_PASSWORD"}
    ]
    for path in (REPO / "infrastructure" / "compose").rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            assert not any(value in text for value in secrets_in_env), f"a credential leaked into {path.name}"
    assert (stack.root / ".env").stat().st_mode & 0o077 == 0


def test_data_survives_down_and_up_but_not_reset(stack: Stack) -> None:
    sql = "create table if not exists persist_check(v int); insert into persist_check values (42);"
    assert stack.exec("postgres", "sh", "-c", f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "{sql}"').returncode == 0
    creds = stack.credentials()
    access, secret = creds["REX_S3_ACCESS_KEY"], creds["REX_S3_SECRET_KEY"]
    assert s3_request(stack, "PUT", "/rex-persist", access=access, secret=secret)[0] == 200
    assert s3_request(stack, "PUT", "/rex-persist/kept.txt", b"kept", access, secret)[0] == 200
    broker = nats_as_rex(stack)
    stream = json.dumps({"name": "REX_PERSIST", "subjects": ["rex.persist.>"], "storage": "file"}).encode()
    assert "error" not in broker.request("$JS.API.STREAM.CREATE.REX_PERSIST", stream)
    assert broker.request("rex.persist.kept", b"kept").get("seq") == 1, "JetStream acknowledges the stored message"
    broker.close()
    assert stack.script("down").returncode == 0
    assert stack.script("up", "--services", "postgres", "valkey", "versitygw", "nats", "otel-collector").returncode == 0
    out = stack.exec(
        "postgres", "sh", "-c", 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "select v from persist_check"'
    )
    assert out.stdout.strip() == "42"
    assert s3_request(stack, "GET", "/rex-persist/kept.txt", access=access, secret=secret) == (200, b"kept")
    broker = nats_as_rex(stack)
    assert broker.request("$JS.API.STREAM.INFO.REX_PERSIST")["state"]["messages"] == 1
    broker.close()
