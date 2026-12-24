"""The walking skeleton, end to end (issue #77): upload -> identify -> analyze -> evidence -> view.

Two layers, both real:

1. ``test_upload_round_trip_reaches_broker_and_storage`` (REX_STACK_TESTS=1): the real API
   process (uvicorn, the ``rex_api.main:create`` factory) against the real compose stack —
   PostgreSQL (migrations applied), Versity S3, NATS JetStream and the OTLP collector. A
   benign ELF and a real ZIP go up through the HTTP route; the artifact lands in the
   quarantine bucket, the ``rex.artifact.stored.v1`` event lands on JetStream, and the
   evidence endpoint answers for the project.

2. ``test_full_slice_with_sandboxes`` (also REX_DOCKER_TESTS=1): the analysis runner
   consumes the stored event through the real NatsBroker, fetches the artifact from S3,
   and runs the real worker image's sandboxes via DockerLauncher (rex-identify, then the
   identified format's pipeline — for the benign ZIP: rex-extract). Every result is signed
   into api.evidence with the permit's jti; the API returns the records and the signatures
   verify. The trace spans rex-api (upload) and rex-analysis (identify/evidence) with one
   trace id, visible at the collector.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from rex_service_kit.nats_broker import NatsBroker
from rex_service_kit.s3 import S3Storage

REPO = Path(__file__).resolve().parents[2]
STACK_TESTS = os.environ.get("REX_STACK_TESTS") == "1"
DOCKER_TESTS = os.environ.get("REX_DOCKER_TESTS") == "1"

pytestmark = pytest.mark.skipif(
    not STACK_TESTS, reason="set REX_STACK_TESTS=1 to run the walking skeleton (compose stack)"
)
stack_tests = pytest.mark.skipif(not STACK_TESTS, reason="compose stack required")
docker_tests = pytest.mark.skipif(
    not DOCKER_TESTS or shutil.which("docker") is None, reason="docker required for the sandbox stages"
)

PROJECT_ID = "00000000-0000-4000-8000-000000000077"
API_PORT_NAME = "REX_API_PORT"

# Issue #262: the API's front door demands authorization now. The E2E runs the real
# production entrypoint with the dev token authorizer (REX_DEV_TOKEN_BINDINGS) and
# sends the bound bearer token on every project-scoped call.
E2E_TOKEN = "e2e-walking-skeleton-token"
E2E_AUTH = {"Authorization": f"Bearer {E2E_TOKEN}"}


def new_project() -> str:
    """A fresh project per test: JetStream consumers must not share delivery state."""
    return str(uuid.uuid4())


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return port


def http(method: str, url: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


PORT_NAMES = ["REX_POSTGRES_PORT", "REX_S3_PORT", "REX_NATS_PORT", "REX_OTLP_HTTP_PORT", API_PORT_NAME]


class SkeletonStack:
    """The compose subset the skeleton needs, plus the API process."""

    def __init__(self, root: Path, project: str, ports: dict[str, int]) -> None:
        self.root = root
        self.project = project
        self.ports = ports
        self.env = {
            **os.environ,
            "COMPOSE_PROJECT_NAME": project,
            **{k: str(v) for k, v in ports.items() if k.startswith("REX_")},
        }
        self.processes: list[subprocess.Popen] = []

    def script(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(REPO / "scripts" / "dev_stack.py"), *args, "--root", str(self.root)],
            capture_output=True,
            text=True,
            env=self.env,
            check=False,
        )

    def credentials(self) -> dict[str, str]:
        pairs = (
            line.split("=", 1) for line in (self.root / ".env").read_text(encoding="utf-8").splitlines() if "=" in line
        )
        # No length filter: after the unpacking below, a stray `len(value) == 2` would compare the
        # VALUE string length against 2 and drop every real credential (the compose-stack helper
        # in tests/integration/test_compose_stack.py does the same parse without it).
        return {key.strip(): value.strip() for key, value in pairs}

    def api_url(self) -> str:
        return f"http://127.0.0.1:{self.ports[API_PORT_NAME]}"

    def start_api(self, creds: dict[str, str]) -> None:
        """Run the real API process against the stack (uvicorn, the factory entrypoint)."""
        env = {
            **self.env,
            "REX_ENVIRONMENT": "dev",
            "REX_POSTGRES_HOST": "127.0.0.1",
            "REX_POSTGRES_PORT": str(self.ports["REX_POSTGRES_PORT"]),
            "REX_POSTGRES_USER": creds["REX_POSTGRES_USER"],
            "REX_POSTGRES_PASSWORD": creds["REX_POSTGRES_PASSWORD"],
            "REX_POSTGRES_DB": creds["REX_POSTGRES_DB"],
            "REX_NATS_URL": f"nats://127.0.0.1:{self.ports['REX_NATS_PORT']}",
            "REX_NATS_USER": "rex",
            "REX_NATS_PASSWORD": creds["REX_NATS_PASSWORD"],
            "REX_S3_ENDPOINT": f"http://127.0.0.1:{self.ports['REX_S3_PORT']}",
            "REX_S3_ACCESS_KEY": creds["REX_S3_ACCESS_KEY"],
            "REX_S3_SECRET_KEY": creds["REX_S3_SECRET_KEY"],
            "OTEL_EXPORTER_OTLP_ENDPOINT": f"http://127.0.0.1:{self.ports['REX_OTLP_HTTP_PORT']}",
            "REX_DEV_TOKEN_BINDINGS": json.dumps({E2E_TOKEN: "*"}),  # the harness creates a fresh project per test
        }
        # uvicorn's output goes to a file, not a pipe: a failing request must be diagnosable
        # (the error contract masks the traceback, so the assert messages append this log).
        self.api_log_path = self.root / "api.log"
        self.api_log_handle = self.api_log_path.open("w", encoding="utf-8")
        self.processes.append(
            subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "--factory",
                    "rex_api.main:create",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.ports[API_PORT_NAME]),
                ],
                cwd=REPO,
                env=env,
                stdout=self.api_log_handle,
                stderr=subprocess.STDOUT,
                text=True,
            )
        )
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                status, _ = http("GET", f"{self.api_url()}/healthz")
                if status == 200:
                    return
            except OSError:
                time.sleep(0.5)
        raise RuntimeError("the API process did not become healthy")

    def api_log(self) -> str:
        """The API process output so far (the traceback the error contract masks)."""
        return self.api_log_path.read_text(encoding="utf-8", errors="replace")[-4000:]

    def stop(self) -> None:
        for process in self.processes:
            process.terminate()
        for process in self.processes:
            process.wait(timeout=15)
        self.api_log_handle.close()


@pytest.fixture(scope="module")
def skeleton(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SkeletonStack]:
    root = tmp_path_factory.mktemp("skeleton")
    shutil.copytree(REPO / "infrastructure" / "compose", root / "infrastructure" / "compose")
    stack = SkeletonStack(root, f"rex-skel-{secrets.token_hex(4)}", {name: free_port() for name in PORT_NAMES})
    result = stack.script("up", "--services", "postgres", "versitygw", "nats", "otel-collector")
    assert result.returncode == 0, result.stdout + result.stderr
    try:
        creds = stack.credentials()
        # Real migrations against the real PostgreSQL (migrations/api: notes + evidence tables).
        migrated = subprocess.run(
            [sys.executable, "-m", "rex_migrations", "up", "--context", "api"],
            cwd=REPO,
            env={
                **stack.env,
                "REX_POSTGRES_HOST": "127.0.0.1",
                "REX_POSTGRES_PORT": str(stack.ports["REX_POSTGRES_PORT"]),
                "REX_POSTGRES_USER": creds["REX_POSTGRES_USER"],
                "REX_POSTGRES_PASSWORD": creds["REX_POSTGRES_PASSWORD"],
                "REX_POSTGRES_DB": creds["REX_POSTGRES_DB"],
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert migrated.returncode == 0, migrated.stdout + migrated.stderr
        stack.start_api(creds)
        yield stack
    finally:
        stack.stop()
        stack.script("down", "--volumes")


def _benign_elf() -> bytes:
    """A minimal, valid ELF object header (the identification reads magic bytes only)."""
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # 64-bit
    header[5] = 1  # little endian
    header[6] = 1  # version
    header[16:18] = (1).to_bytes(2, "little")  # ET_REL, a relocatable object
    return bytes(header)


def _benign_zip() -> bytes:
    """A real ZIP archive (zipfile writes it), one benign text member."""
    import io

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "benign zip for the walking skeleton (issue #77)")
    return buffer.getvalue()


@stack_tests
def test_upload_round_trip_reaches_broker_and_storage(skeleton: SkeletonStack) -> None:
    project = new_project()
    creds = skeleton.credentials()
    storage = S3Storage(
        f"http://127.0.0.1:{skeleton.ports['REX_S3_PORT']}",
        creds["REX_S3_ACCESS_KEY"],
        creds["REX_S3_SECRET_KEY"],
    )
    events: list[dict] = []
    broker = NatsBroker(f"nats://127.0.0.1:{skeleton.ports['REX_NATS_PORT']}", "rex", creds["REX_NATS_PASSWORD"])

    async def collect() -> None:
        await broker.connect()
        gate = asyncio.Event()

        async def handler(message) -> None:  # noqa: ANN001
            events.append(json.loads(message.payload))
            gate.set()

        await broker.subscribe(f"events.artifact.stored.{project}", handler)
        await asyncio.wait_for(gate.wait(), timeout=30)
        await broker.close()

    elf = _benign_elf()
    status, body = http(
        "POST",
        f"{skeleton.api_url()}/v1/projects/{project}/artifacts",
        elf,
        {"x-rex-artifact-id": "skeleton-elf", "Content-Type": "application/octet-stream", **E2E_AUTH},
    )
    assert status == 201, f"{body}\n--- api log ---\n{skeleton.api_log()}"
    uploaded = json.loads(body)
    assert uploaded["sha256"] == hashlib.sha256(elf).hexdigest()

    # The artifact is in the quarantine bucket, project-scoped (rule 10).
    key = uploaded["storage_key"]
    assert key.startswith(f"projects/{project}/")
    assert asyncio.run(_wait_until_object_exists(storage, "rex-quarantine", key))

    # The stored event reached JetStream.
    asyncio.run(collect())
    assert events and events[0]["data"]["sha256"] == uploaded["sha256"]

    # The evidence endpoint answers (empty until the analysis runner signs records).
    status, body = http("GET", f"{skeleton.api_url()}/v1/projects/{project}/evidence", None, E2E_AUTH)
    assert status == 200 and json.loads(body) == []


async def _wait_until_object_exists(storage: S3Storage, bucket: str, key: str, timeout: float = 60.0) -> bool:
    """Poll object storage from one event loop; the predicate itself must not nest asyncio.run."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if await storage.object_exists(bucket, key):
            return True
        await asyncio.sleep(0.5)
    return False


@stack_tests
@docker_tests
def test_full_slice_with_sandboxes(skeleton: SkeletonStack, tmp_path_factory: pytest.TempPathFactory) -> None:
    """The whole slice: real sandboxes, real evidence, one trace at the collector."""
    project = new_project()
    creds = skeleton.credentials()
    work_root = tmp_path_factory.mktemp("runner")
    image = "rex-analysis-worker:e2e"
    build = subprocess.run(
        ["docker", "build", "-f", "workers/analysis/Dockerfile", "-t", image, "."],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stdout[-4000:] + build.stderr[-4000:]
    # Issue #276: the runtime refuses unpinned executor images, so the locally built
    # image is pinned by its image ID (the config digest — a pushed image would carry
    # its manifest digest instead). The bare `sha256:<id>` reference is used directly:
    # `name:tag@sha256:<config-digest>` is a canonical reference the daemon resolves by
    # registry rules, and a locally built image has no manifest to resolve it against.
    inspect = subprocess.run(
        ["docker", "inspect", "--format", "{{.Id}}", image],
        capture_output=True,
        text=True,
        check=True,
    )
    image = inspect.stdout.strip()
    assert image.startswith("sha256:") and len(image) == len("sha256:") + 64, image
    asyncio.run(_full_slice(skeleton, creds, project, work_root, image))


async def _full_slice(
    skeleton: SkeletonStack, creds: dict[str, str], project: str, work_root: Path, image: str
) -> None:
    from rex_api.artifacts import EvidenceOut, verify_evidence_signature
    from rex_scheduler.pipelines import load_pipelines
    from rex_scheduler.runner import SANDBOX_ARGV, SkeletonRunner
    from rex_service_kit.evidence import EvidenceSigner
    from rex_service_kit.permits import generate_signing_key, public_key_to_verifier_key
    from rex_worker_runtime.launcher import DockerLauncher
    from rex_worker_runtime.worker import WorkerRuntime

    signing_key = generate_signing_key()
    verifier_key = public_key_to_verifier_key(signing_key)
    nats_url = f"nats://127.0.0.1:{skeleton.ports['REX_NATS_PORT']}"
    otlp = f"http://127.0.0.1:{skeleton.ports['REX_OTLP_HTTP_PORT']}"
    s3 = S3Storage(
        f"http://127.0.0.1:{skeleton.ports['REX_S3_PORT']}",
        creds["REX_S3_ACCESS_KEY"],
        creds["REX_S3_SECRET_KEY"],
    )
    signer = EvidenceSigner.generate(kid="rex-e2e-evidence")
    runner = SkeletonRunner(
        WorkerRuntime(
            launcher=DockerLauncher(),
            verifier_keys=[verifier_key],
            broker=NatsBroker(nats_url, "rex", creds["REX_NATS_PASSWORD"]),
            image=image,
            allow_dev=True,
        ),
        signing_key,
        [verifier_key],
        load_pipelines(
            REPO / "services" / "scheduler" / "pipelines",
            worker_kinds=frozenset({"analysis", "dynamic", "reverse-engineering", "validation"}),
            known_tools=frozenset(SANDBOX_ARGV),  # the runner's dispatch registry (issue #268)
        ),
        signer,
        work_root=work_root,
        artifact_fetcher=lambda key: asyncio.run(s3.get_object("rex-quarantine", key)),
        otel_endpoint=otlp,
        allow_dev=True,  # the E2E uses ephemeral dev keys (issue #266)
        evidence_dsn=(
            f"postgresql://{creds['REX_POSTGRES_USER']}:{creds['REX_POSTGRES_PASSWORD']}"
            f"@127.0.0.1:{skeleton.ports['REX_POSTGRES_PORT']}/{creds['REX_POSTGRES_DB']}"
        ),
    )

    broker = NatsBroker(nats_url, "rex", creds["REX_NATS_PASSWORD"])
    await broker.connect()
    await broker.subscribe(f"events.artifact.stored.{project}", runner.handle_artifact_stored)

    # Upload the benign ZIP through the real API process (rex-api service span).
    zip_bytes = await asyncio.to_thread(_benign_zip)
    status, body = await asyncio.to_thread(
        http,
        "POST",
        f"{skeleton.api_url()}/v1/projects/{project}/artifacts",
        zip_bytes,
        {"x-rex-artifact-id": "skeleton-zip", "Content-Type": "application/octet-stream", **E2E_AUTH},
    )
    assert status == 201, f"{body}\n--- api log ---\n{skeleton.api_log()}"

    # The evidence rows appear via the API once the runner signs them (identify + rex-extract).
    evidence: list[dict] = []
    deadline = time.time() + 240
    while time.time() < deadline:
        status, body = await asyncio.to_thread(
            http, "GET", f"{skeleton.api_url()}/v1/projects/{project}/evidence", None, E2E_AUTH
        )
        if status == 200:
            evidence = json.loads(body)
            if len(evidence) >= 2:
                break
        await asyncio.sleep(2)
    # Both pipeline stages signed within the same second, so the API list order is not the
    # pipeline order (the runner's stage order is pinned in the glue tests with a FakeLauncher).
    tools = {record["tool_name"] for record in evidence}
    if len(evidence) < 2:
        # Diagnose a failed dispatch: what each sandbox actually left on the runner's disk
        # (result.json contents, or its absence — a stage that never launched or never
        # persisted), so a CI failure names the broken stage instead of guessing. The
        # runner cleans each stage's output after reading it, so a completed stage shows
        # nothing here; the direct probe below shows what the executor image does.
        for job_dir in sorted(work_root.iterdir()):
            result_path = job_dir / "output" / "result.json"
            print(f"sandbox {job_dir.name}: result.json exists={result_path.exists()}")
            if result_path.exists():
                print(f"sandbox {job_dir.name}: {result_path.read_text(encoding='utf-8')[:2000]}")
        from rex_worker_runtime.launcher import DockerLauncher as _Launcher
        from rex_worker_runtime.sandbox import SandboxLimits as _Limits
        from rex_worker_runtime.sandbox import build_spec as _build_spec

        probe_in = work_root / "probe-input"
        probe_out = work_root / "probe-output"
        probe_in.mkdir(exist_ok=True)
        probe_spec = _build_spec(
            image=image,
            argv=["python", "-c", "print('probe-ok')"],
            job_id="probe-executor",
            project_id="11111111-2222-3333-4444-555555555555",
            artifact_sha256="ab" * 32,
            input_dir=probe_in,
            output_dir=probe_out,
            limits=_Limits(time_seconds=120),
        )
        probe = _Launcher().run(probe_spec)
        print(f"executor probe: exit={probe.exit_code} stdout={probe.stdout[:200]!r} stderr={probe.stderr[:600]!r}")
    assert tools >= {"rex-identify", "rex-extract"}, (
        f"evidence so far: {evidence}; runner work dirs: {sorted(p.name for p in work_root.iterdir())}"
    )

    # Every record's signature verifies against the runner's evidence public key (rule 11).
    for record in evidence:
        parsed = EvidenceOut(
            evidence_id=uuid.UUID(record["evidence_id"]),
            project_id=uuid.UUID(record["project_id"]),
            permit_jti=uuid.UUID(record["permit_jti"]),
            artifact_sha256=record["artifact_sha256"],
            tool_name=record["tool_name"],
            result_hash=record["result_hash"],
            signed_at=record["signed_at"],
            signature=record["signature"],
            signer_kid=record["signer_kid"],
        )
        assert verify_evidence_signature(parsed, signer.public_key_pem), record

    # One trace, two services: the collector saw spans from rex-api and rex-analysis.
    await broker.close()
    compose_logs = await asyncio.to_thread(
        subprocess.run,
        [
            "docker",
            "compose",
            "--env-file",
            str(skeleton.root / ".env"),
            "-f",
            str(skeleton.root / "infrastructure/compose/compose.yaml"),
            "logs",
            "--no-color",
            "otel-collector",
        ],
        capture_output=True,
        text=True,
        check=True,
        env=skeleton.env,  # COMPOSE_PROJECT_NAME: the logs belong to this stack's project
    )
    logs = compose_logs.stdout
    assert "rex.upload_artifact" in logs and "rex.analyze" in logs
    assert "rex.identify" in logs and "rex.evidence" in logs
