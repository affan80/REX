"""Service identity enforcement and rotation against the repository's own NATS config
(issue #344, ADR-0008, issue #267/#297).

The compose integration tests prove this against the real container image in CI; this
module proves the same properties against a locally available `nats-server` binary
(sandbox/VM development), so the enforcement is exercised wherever the repo runs:

- each service identity's allowed subjects work;
- cross-service impersonation (a worker publishing the API's artifact event) is
  refused BY THE SERVER, not by application discipline;
- `$SYS.>` and out-of-role subjects are unreachable for every application identity;
- rotation: a regenerated credential works and the previous one is refused —
  credentials are generated in-test, never printed, never committed.

The tests skip with a clear reason when no nats-server binary is on the machine.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

import nats
import pytest
from nats.errors import Error as NatsError

REPO = Path(__file__).resolve().parents[2]
CONFIG = REPO / "infrastructure" / "compose" / "nats" / "nats.conf"


def _server_binary() -> str | None:
    found = shutil.which("nats-server")
    if found:
        return found
    for candidate in ("/home/z/my-project/deps/bin/nats-server", "/usr/local/bin/nats-server"):
        if os.access(candidate, os.X_OK):
            return candidate
    return None


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class NatsRealm:
    """The repository's NATS config with generated credentials, on a local port."""

    def __init__(self, tmp_path: Path, binary: str, port: int) -> None:
        self.binary = binary
        self.port = port
        # Four generated credentials, one per identity; never printed anywhere.
        self.passwords = {
            "NATS_PASSWORD": "n" + secrets.token_hex(24),
            "NATS_PASSWORD_API": "n" + secrets.token_hex(24),
            "NATS_PASSWORD_SCHEDULER": "n" + secrets.token_hex(24),
            "NATS_PASSWORD_WORKER": "n" + secrets.token_hex(24),
        }
        rendered = CONFIG.read_text(encoding="utf-8")
        # Longest names first: `$NATS_PASSWORD` is a prefix of `$NATS_PASSWORD_API`.
        for name in sorted(self.passwords, key=len, reverse=True):
            rendered = rendered.replace(f"${name}", self.passwords[name])
        rendered = rendered.replace("listen: 0.0.0.0:4222", f"listen: 127.0.0.1:{port}")
        rendered = rendered.replace("store_dir: /data", f"store_dir: {tmp_path / 'jetstream'}")
        rendered = rendered.replace("http: 127.0.0.1:8222", f"http: 127.0.0.1:{_free_port()}")
        self.config_path = tmp_path / "nats.conf"
        self.config_path.write_text(rendered, encoding="utf-8")
        self.config_path.chmod(0o600)
        self.process: subprocess.Popen | None = None

    def start(self) -> None:
        self.process = subprocess.Popen(
            [self.binary, "-c", str(self.config_path), "-p", str(self.port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if self._accepting():
                return
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"nats-server exited early: {self.process.stdout.read()[-2000:] if self.process.stdout else ''}"
                )
            time.sleep(0.1)
        raise RuntimeError("nats-server did not become ready")

    def _accepting(self) -> bool:
        with socket.socket() as sock:
            sock.settimeout(0.3)
            return sock.connect_ex(("127.0.0.1", self.port)) == 0

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                self.process.kill()
            self.process = None

    def regenerate_worker_password(self) -> None:
        """Rotation: a new credential for rex-worker replaces the old one on restart."""
        self.passwords["NATS_PASSWORD_WORKER"] = "n" + secrets.token_hex(24)
        rendered = CONFIG.read_text(encoding="utf-8")
        # Longest names first: `$NATS_PASSWORD` is a prefix of `$NATS_PASSWORD_API`.
        for name in sorted(self.passwords, key=len, reverse=True):
            rendered = rendered.replace(f"${name}", self.passwords[name])
        rendered = rendered.replace("listen: 0.0.0.0:4222", f"listen: 127.0.0.1:{self.port}")
        rendered = rendered.replace("store_dir: /data", "store_dir: /tmp/rex-nats-identity-js")
        rendered = rendered.replace("http: 127.0.0.1:8222", f"http: 127.0.0.1:{_free_port()}")
        self.config_path.write_text(rendered, encoding="utf-8")

    async def connect(self, user: str, password: str, *, timeout: float = 3.0):
        return await nats.connect(
            servers=[f"nats://rex-{user}:{password}@127.0.0.1:{self.port}"],
            connect_timeout=timeout,
            allow_reconnect=False,
        )


@pytest.fixture(scope="module")
def realm(tmp_path_factory: pytest.TempPathFactory):
    binary = _server_binary()
    if binary is None:
        pytest.skip("no nats-server binary on this machine (CI covers this in the Compose job)")
    tmp = tmp_path_factory.mktemp("nats-identity")
    realm = NatsRealm(tmp, binary, _free_port())
    realm.start()
    try:
        yield realm
    finally:
        realm.stop()


async def _publish_violation(realm: NatsRealm, user: str, password: str, subject: str) -> str | None:
    """Publish one message and return the server's error text, if it refused us.

    Authorization violations are fatal: the server answers -ERR and closes the
    connection, which nats-py surfaces through the error callback and a closed NC.
    """
    errors: list[str] = []

    async def on_error(error: Exception) -> None:  # noqa: ANN001 - nats-py signature
        errors.append(str(error))

    nc = await nats.connect(
        servers=[f"nats://rex-{user}:{password}@127.0.0.1:{realm.port}"],
        connect_timeout=3,
        allow_reconnect=False,
        error_cb=on_error,
    )
    try:
        await nc.publish(subject, b"probe")
        await nc.flush()
        for _ in range(30):
            if errors or not nc.is_connected:
                break
            await asyncio.sleep(0.05)
        return errors[0] if errors else ("closed" if not nc.is_connected else None)
    finally:
        try:
            await nc.drain()
        except NatsError:
            pass


def test_the_api_publishes_its_own_event_subject(realm) -> None:  # noqa: ANN001
    async def main() -> None:
        nc = await realm.connect("api", realm.passwords["NATS_PASSWORD_API"])
        try:
            await nc.publish("events.artifact.stored.11111111-1111-4111-8111-111111111111", b"ok")
            await nc.flush()
        finally:
            await nc.drain()

    asyncio.run(main())


def test_a_worker_cannot_impersonate_the_api_event(realm) -> None:  # noqa: ANN001
    async def main() -> None:
        refusal = await _publish_violation(
            realm,
            "worker",
            realm.passwords["NATS_PASSWORD_WORKER"],
            "events.artifact.stored.22222222-2222-4222-8222-222222222222",
        )
        assert refusal is not None, "the server must refuse rex-worker publishing the API's event subject"

    asyncio.run(main())


def test_a_scheduler_cannot_publish_the_api_event(realm) -> None:  # noqa: ANN001
    async def main() -> None:
        refusal = await _publish_violation(
            realm,
            "scheduler",
            realm.passwords["NATS_PASSWORD_SCHEDULER"],
            "events.artifact.stored.33333333-3333-4333-8333-333333333333",
        )
        assert refusal is not None, "rex-scheduler publishes jobs and evidence events, not artifact events"

    asyncio.run(main())


def test_the_worker_publishes_its_own_result_subject(realm) -> None:  # noqa: ANN001
    async def main() -> None:
        nc = await realm.connect("worker", realm.passwords["NATS_PASSWORD_WORKER"])
        try:
            await nc.publish("events.result.done", b"ok")
            await nc.flush()
        finally:
            await nc.drain()

    asyncio.run(main())


def test_no_application_identity_reaches_the_system_subject(realm) -> None:  # noqa: ANN001
    async def main() -> None:
        for user, password in (
            ("api", realm.passwords["NATS_PASSWORD_API"]),
            ("scheduler", realm.passwords["NATS_PASSWORD_SCHEDULER"]),
            ("worker", realm.passwords["NATS_PASSWORD_WORKER"]),
        ):
            refusal = await _publish_violation(realm, user, password, "$SYS.REQ.USER.INFO")
            assert refusal is not None, f"rex-{user} must not reach $SYS"

    asyncio.run(main())


def test_an_application_identity_cannot_publish_arbitrary_subjects(realm) -> None:  # noqa: ANN001
    async def main() -> None:
        refusal = await _publish_violation(realm, "api", realm.passwords["NATS_PASSWORD_API"], "events.results.forged")
        assert refusal is not None, "no application identity holds a wildcard publish"

    asyncio.run(main())


def test_an_anonymous_client_is_refused(realm) -> None:  # noqa: ANN001
    async def main() -> None:
        with pytest.raises(NatsError):
            await nats.connect(
                servers=[f"nats://127.0.0.1:{realm.port}"],
                connect_timeout=3,
                allow_reconnect=False,
            )

    asyncio.run(main())


def test_rotation_replaces_the_worker_credential(realm) -> None:  # noqa: ANN001
    """Rotate rex-worker's credential: the new one works, the old one is refused —
    the revocation is the server's, not the application's."""
    old_password = realm.passwords["NATS_PASSWORD_WORKER"]

    async def old_works() -> None:
        nc = await realm.connect("worker", old_password)
        await nc.drain()

    asyncio.run(old_works())

    realm.stop()
    realm.regenerate_worker_password()
    realm.start()

    async def old_refused() -> None:
        with pytest.raises(NatsError):
            await realm.connect("worker", old_password, timeout=5)

    async def new_accepted() -> None:
        nc = await realm.connect("worker", realm.passwords["NATS_PASSWORD_WORKER"])
        await nc.publish("events.result.rotated", b"ok")
        await nc.flush()
        await nc.drain()

    asyncio.run(old_refused())
    asyncio.run(new_accepted())
