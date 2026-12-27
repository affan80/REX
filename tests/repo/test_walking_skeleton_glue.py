"""Unit tests for the walking-skeleton glue (issue #77).

The real compose E2E runs in tests/end-to-end (CI); these tests pin the contracts that
make it possible: the stdlib S3 client's signing and streaming, the OTLP span payload,
the sandbox tool dispatch, and the API upload/evidence routes with fakes.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import pytest
from fastapi.testclient import TestClient
from rex_api.app import create_api
from rex_api.artifacts import ARTIFACT_STORED_EVENT, EvidenceOut, verify_evidence_signature
from rex_api.settings import ApiSettings
from rex_contracts.events.event_envelope import EventEnvelope
from rex_scheduler.pipelines import load_pipelines
from rex_scheduler.runner import EvidenceRow, SkeletonRunner
from rex_service_kit.broker import InMemoryBroker, Message
from rex_service_kit.evidence import EvidenceSigner
from rex_service_kit.nats_broker import NatsBroker, _matches
from rex_service_kit.permits import generate_signing_key
from rex_service_kit.s3 import S3Error, S3Storage
from rex_service_kit.telemetry import span, trace_hex
from rex_worker_runtime.launcher import FakeLauncher
from rex_worker_runtime.worker import WorkerRuntime

REPO = Path(__file__).resolve().parents[2]
PROJECT = uuid.UUID("00000000-0000-4000-8000-00000000000a")


def _run(coro):
    return asyncio.run(coro)


# --- S3 client ---------------------------------------------------------------------------------------


class _S3Fake(BaseHTTPRequestHandler):
    """Records signed requests; answers 200 with the body for GET."""

    protocol_version = "HTTP/1.0"
    calls: list[tuple] = []
    objects: dict[str, bytes] = {}

    def do_GET(self) -> None:  # noqa: N802
        _S3Fake.calls.append(("GET", self.path, dict(self.headers)))
        body = _S3Fake.objects.get(self.path.split("?")[0])
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        _S3Fake.calls.append(("PUT", self.path, dict(self.headers), self.rfile.read(length)))
        _S3Fake.objects[self.path] = _S3Fake.calls[-1][3]
        self.send_response(200)
        self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        _S3Fake.calls.append(("HEAD", self.path, dict(self.headers)))
        self.send_response(200 if self.path in _S3Fake.objects else 404)
        self.end_headers()

    def log_message(self, *args) -> None:  # noqa: N802
        pass


@pytest.fixture()
def s3_server() -> str:
    _S3Fake.calls.clear()
    _S3Fake.objects.clear()
    server = HTTPServer(("127.0.0.1", 0), _S3Fake)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_s3_put_and_get_round_trip_is_signed(s3_server: str) -> None:
    storage = S3Storage(s3_server, "ak", "sk", default_bucket="rex-quarantine")
    sha = _run(storage.put_object("rex-quarantine", "k.txt", b"hello"))
    assert sha == hashlib.sha256(b"hello").hexdigest()
    assert _run(storage.get_object("rex-quarantine", "k.txt")) == b"hello"
    assert _run(storage.object_exists("rex-quarantine", "k.txt")) is True
    put = [call for call in _S3Fake.calls if call[0] == "PUT"][0]
    authorization = put[2]["Authorization"]
    assert authorization.startswith("AWS4-HMAC-SHA256 Credential=ak/") and "SignedHeaders=" in authorization


def test_s3_stream_put_computes_the_hash_and_uploads_every_byte(s3_server: str) -> None:
    storage = S3Storage(s3_server, "ak", "sk", default_bucket="rex-quarantine")
    data = b"x" * 5000
    written = _run(storage.stream_put("proj/key", iter([data[:100], data[100:]]), len(data)))
    assert written == len(data)
    put = [call for call in _S3Fake.calls if call[0] == "PUT"][0]
    assert put[1] == "/rex-quarantine/proj/key"
    assert hashlib.sha256(put[3]).hexdigest() == hashlib.sha256(data).hexdigest()


def test_s3_stream_put_refuses_a_stream_longer_than_expected(s3_server: str) -> None:
    storage = S3Storage(s3_server, "ak", "sk", default_bucket="rex-quarantine")
    with pytest.raises(S3Error, match="expected size"):
        _run(storage.stream_put("proj/key", iter([b"ab", b"cd"]), 2))


def test_s3_presign_get_builds_a_query_url(s3_server: str) -> None:
    storage = S3Storage(s3_server, "ak", "sk", default_bucket="rex-quarantine")
    url = _run(storage.presign_get("rex-quarantine", "k.txt", 300))
    assert url.startswith(s3_server)
    assert "X-Amz-Algorithm=AWS4-HMAC-SHA256" in url and "X-Amz-Signature=" in url and "X-Amz-Expires=300" in url


# --- NATS broker contract ----------------------------------------------------------------------------


def test_nats_broker_publish_connects_lazily_and_surfaces_connection_failures() -> None:
    """The uvicorn factory builds the broker before the loop exists: connect happens on first use."""
    from nats.errors import Error as NatsError

    broker = NatsBroker("nats://127.0.0.1:1", "rex", "pw", connect_timeout=1.0)
    envelope_message = Message(
        subject=f"events.artifact.stored.{PROJECT}",
        payload=b"{}",
        key="k",
        project_id=PROJECT,
    )
    with pytest.raises(NatsError):
        _run(broker.publish(envelope_message))


def test_nats_wildcard_matching() -> None:
    assert _matches("events.artifact.stored.*", f"events.artifact.stored.{PROJECT}")
    assert _matches("events.>", f"events.a.b.{PROJECT}")
    assert not _matches("jobs.analysis.*", f"events.result.{PROJECT}")
    assert not _matches("events.result.*", f"events.result.{PROJECT}.extra")


# --- telemetry ---------------------------------------------------------------------------------------


def test_span_export_posts_otlp_json_to_the_collector(s3_server: str) -> None:
    received: list[bytes] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args) -> None:  # noqa: N802
            pass

    server = HTTPServer(("127.0.0.1", 0), Receiver)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        with span(
            "rex.test",
            f"http://127.0.0.1:{server.server_port}",
            service="rex-api",
            attributes={"rex.artifact.sha256": "abc"},
        ) as current:
            current["attributes"]["extra"] = 1
        assert len(received) == 1
        payload = json.loads(received[0])
        otlp_span = payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        assert otlp_span["name"] == "rex.test"
        assert otlp_span["traceId"] == trace_hex(current["trace_id"])
        attribute_keys = {attribute["key"] for attribute in otlp_span["attributes"]}
        assert {"rex.artifact.sha256", "extra"} <= attribute_keys
    finally:
        server.shutdown()


def test_span_export_failure_never_raises() -> None:
    with span("rex.test", "http://127.0.0.1:1", export_on_exit=True):
        pass  # the endpoint does not exist; exporting must not raise


def test_trace_ids_are_nonzero() -> None:
    from rex_service_kit.telemetry import new_trace_id

    assert new_trace_id() > 0


# --- the API routes ----------------------------------------------------------------------------------


class _FakeStorage:
    def __init__(self) -> None:
        self.stored: dict[str, bytes] = {}

    async def stream_put(self, key: str, stream, expected_size: int) -> int:
        chunks = [chunk for chunk in stream]
        self.stored[key] = b"".join(chunks)
        return len(self.stored[key])

    async def object_exists(self, bucket: str, key: str) -> bool:
        return key in self.stored


class _AllowAll:
    """The glue tests exercise upload mechanics, not authorization (issue #262)."""

    async def authorize(self, request, project_id, action, **_: object) -> None:  # noqa: ARG002
        return None


class _RecordingAudit:
    """DB-free audit sink (issue #270): the glue tests assert the trail separately."""

    def __init__(self) -> None:
        self.records: list[tuple[object, str, str, dict]] = []

    async def write(self, project_id, action: str, result: str, detail: dict, **_: object) -> None:
        self.records.append((project_id, action, result, detail))


def _make_app(broker: InMemoryBroker, storage: _FakeStorage, settings: ApiSettings | None = None):
    return create_api(
        settings or _fake_settings(), _AllowAll(), broker=broker, storage=storage, audit_sink=_RecordingAudit()
    )


def _fake_settings() -> ApiSettings:
    return ApiSettings(
        postgres_host="127.0.0.1", postgres_port=1, postgres_user="u", postgres_password="p", postgres_db="d"
    )


def test_upload_artifact_publishes_the_stored_event(api_settings) -> None:
    """The allowed upload runs the project's archived gate (issue #345), a real
    database leg, so this test runs against the migrated test database."""
    broker = InMemoryBroker()
    storage = _FakeStorage()
    app = _make_app(broker, storage, settings=api_settings)
    client = TestClient(app)
    queue = _run(broker.subscribe(f"events.artifact.stored.{PROJECT}"))
    payload = b"\x7fELF" + b"benign" * 8
    response = client.post(
        f"/v1/projects/{PROJECT}/artifacts",
        content=payload,
        headers={"x-rex-artifact-id": "art-1", "Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["sha256"] == hashlib.sha256(payload).hexdigest()
    assert body["storage_key"].endswith("art-1")
    assert list(storage.stored) == [body["storage_key"]]
    message = queue.get_nowait()
    envelope = json.loads(message.payload)
    assert envelope["type"] == ARTIFACT_STORED_EVENT
    assert envelope["data"]["sha256"] == body["sha256"]
    assert "trace_id" in envelope["data"]


def test_upload_without_the_artifact_id_header_is_rejected() -> None:
    client = TestClient(_make_app(InMemoryBroker(), _FakeStorage()))
    response = client.post(f"/v1/projects/{PROJECT}/artifacts", content=b"x")
    assert response.status_code == 400


def test_evidence_signature_verification_uses_the_canonical_payload() -> None:
    signer = EvidenceSigner.generate()
    payload = json.dumps(
        {
            "evidence_id": "00000000-0000-4000-8000-0000000000e1",
            "project_id": str(PROJECT),
            "permit_jti": "00000000-0000-4000-8000-0000000000e2",
            "artifact_sha256": "a" * 64,
            "tool_name": "yara",
            "result_hash": "b" * 64,
            "signed_at": 1,
            "signer_kid": signer.kid,
        },
        sort_keys=True,
    ).encode()
    signature = signer._signer.sign(payload)
    record = EvidenceOut(
        evidence_id=uuid.UUID("00000000-0000-4000-8000-0000000000e1"),
        project_id=PROJECT,
        permit_jti=uuid.UUID("00000000-0000-4000-8000-0000000000e2"),
        artifact_sha256="a" * 64,
        tool_name="yara",
        result_hash="b" * 64,
        signed_at=1,
        signature=signature.hex(),
        signer_kid=signer.kid,
    )
    assert verify_evidence_signature(record, signer.public_key_pem) is True


# --- the sandbox dispatch ----------------------------------------------------------------------------


def test_worker_main_dispatches_rex_identify(tmp_path: Path) -> None:
    import sys

    sys.path.insert(0, str(REPO / "workers" / "analysis" / "src"))
    from rex_analysis_worker.__main__ import main

    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "sample.bin").write_bytes(b"\x7fELF" + b"\x00" * 16)
    output_dir = tmp_path / "output"
    code = main(["rex-identify", str(input_dir), "--output", str(output_dir)])
    assert code == 0
    contract = json.loads((output_dir / "result.json").read_text())
    assert contract["tool"]["name"] == "rex-identify"
    assert contract["findings"][0]["format"] == "elf"


def test_worker_main_dispatches_unknown_tools_through_the_tool_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    sys.path.insert(0, str(REPO / "workers" / "analysis" / "src"))
    from rex_analysis_worker.__main__ import main

    # A fake "yara" on PATH: prints the yara match line, proving the runner parses the real contract.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "yara"
    fake.write_text("#!/bin/sh\necho 'BAD_RULE /rex/input/sample.bin'\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{__import__('os').environ['PATH']}")
    output_dir = tmp_path / "out"
    code = main(["yara", "/rex/input/rules.yar", "/rex/input", "--rex-output", str(output_dir)])
    assert code == 0
    contract = json.loads((output_dir / "result.json").read_text())
    assert contract["tool"]["name"] == "yara"
    assert contract["findings"] == [{"kind": "yara_match", "rule": "BAD_RULE", "path": "/rex/input/sample.bin"}]


def test_tool_runner_drops_malformed_yara_lines() -> None:
    from rex_analysis_worker.tool_runner import parse_yara

    assert parse_yara("good_rule /x\nnot-a-match\nanother_rule /y") == [
        {"kind": "yara_match", "rule": "good_rule", "path": "/x"},
        {"kind": "yara_match", "rule": "another_rule", "path": "/y"},
    ]


def test_tool_runner_parses_syft_json_and_drops_garbage() -> None:
    from rex_analysis_worker.tool_runner import parse_syft

    good = json.dumps(
        {"artifacts": [{"name": "curl", "version": "8.5.0", "type": "binary", "foundBy": "binary-cataloger"}]}
    )
    assert parse_syft(good)[0]["kind"] == "syft_package"
    assert parse_syft("not json") == []


# --- the runner ---------------------------------------------------------------------------------------


class _StageLauncher:
    """A launcher that writes the contract each stage would produce (identify vs extract)."""

    def __init__(self, identified_format: str) -> None:
        self.specs = []
        self.identified_format = identified_format

    def run(self, spec) -> object:
        from rex_worker_runtime.launcher import SandboxResult

        self.specs.append(spec)
        output_dir = spec.output_dir
        output_dir.mkdir(parents=True, exist_ok=True)
        output_dir.chmod(0o777)
        tool_name = spec.argv[0]
        if tool_name == "rex-identify":
            payload = {
                "tool": {"name": "rex-identify", "version": "1"},
                "findings": [
                    {
                        "kind": "identify",
                        "path": "sample.bin",
                        "format": self.identified_format,
                        "mime": "",
                        "extensions": [],
                        "extension_matches": True,
                        "confidence": "magic",
                    }
                ],
                "exit_code": 0,
                "timed_out": False,
            }
        else:
            payload = {
                "tool": {"name": tool_name, "version": "pinned"},
                "findings": [],
                "exit_code": 0,
                "timed_out": False,
            }
        (output_dir / "result.json").write_text(json.dumps(payload), encoding="utf-8")
        return SandboxResult(exit_code=0, stdout="ok", stderr="")


def _runner(broker: InMemoryBroker, work_root: Path, signing_key, launcher=None, evidence_sink=None) -> SkeletonRunner:
    from rex_service_kit.permits import public_key_to_verifier_key

    pipelines = load_pipelines(
        REPO / "services" / "scheduler" / "pipelines",
        worker_kinds=frozenset({"analysis", "dynamic", "reverse-engineering", "validation"}),
        known_tools=frozenset({"rex-identify", "rex-extract", "yara", "syft", "binwalk"}),
    )
    runtime = WorkerRuntime(
        launcher=launcher if launcher is not None else FakeLauncher(),
        verifier_keys=[public_key_to_verifier_key(signing_key)],
        broker=broker,
        image="fake@sha256:" + "ab" * 32,
        allow_dev=True,
    )
    return SkeletonRunner(
        runtime,
        signing_key,
        [public_key_to_verifier_key(signing_key)],
        pipelines,
        EvidenceSigner.generate(),
        work_root=work_root,
        artifact_fetcher=lambda key: _FAKE_ARTIFACTS[key],
        evidence_sink=evidence_sink,
        allow_dev=True,  # the glue tests use ephemeral dev keys (issue #266)
    )


_FAKE_ARTIFACTS: dict[str, bytes] = {}
ELF = b"\x7fELF" + b"benign elf" * 4
ZIP = b"PK\x03\x04" + b"benign zip" * 4


def _stored_message(sha_key: str, sha256_value: str) -> Message:
    return Message(
        subject=f"events.artifact.stored.{PROJECT}",
        payload=EventEnvelope(
            id=uuid.uuid4(),
            type=ARTIFACT_STORED_EVENT,
            occurred_at=datetime.now(tz=UTC),
            project_id=PROJECT,
            data={"sha256": sha256_value, "storage_key": sha_key, "trace_id": 7, "span_id": 9},
        )
        .model_dump_json()
        .encode(),
        key="m1",
        project_id=PROJECT,
    )


def test_runner_identifies_elf_and_signs_its_evidence(tmp_path: Path) -> None:
    signing_key = generate_signing_key()
    broker = InMemoryBroker()
    runner = _runner(broker, tmp_path, signing_key)
    _FAKE_ARTIFACTS["projects/a/elf"] = ELF
    rows = _run(runner.handle_artifact_stored(_stored_message("projects/a/elf", hashlib.sha256(ELF).hexdigest())))
    # The binary pipeline triggers on "pe", not "elf" — the slice signs the identification only.
    assert [row.tool_name for row in rows] == ["rex-identify"]
    assert rows[0].artifact_sha256 == hashlib.sha256(ELF).hexdigest()


def test_runner_runs_the_archive_pipeline_for_a_zip(tmp_path: Path) -> None:
    signing_key = generate_signing_key()
    broker = InMemoryBroker()
    runner = _runner(broker, tmp_path, signing_key, launcher=_StageLauncher("zip"))
    _FAKE_ARTIFACTS["projects/a/zip"] = ZIP
    rows = _run(runner.handle_artifact_stored(_stored_message("projects/a/zip", hashlib.sha256(ZIP).hexdigest())))
    # identify + the archive pipeline's rex-extract stage.
    assert [row.tool_name for row in rows] == ["rex-identify", "rex-extract"]
    assert rows[0].permit_jti != rows[1].permit_jti  # each stage ran under its own permit


class _CrashingStageLauncher(_StageLauncher):
    """The identify job succeeds; every later job explodes (the #268 stage crash)."""

    def run(self, spec) -> object:
        if spec.argv[0] != "rex-identify":
            raise RuntimeError("sandbox stage exploded")
        return super().run(spec)


def test_runner_construction_rejects_a_drifted_pipeline(tmp_path: Path) -> None:
    """A pipeline stage with no sandbox argv must fail the scheduler at startup,
    not crash the whole slice after earlier stages already spent permits (#268)."""
    from rex_scheduler.pipelines import PipelineDefinition, PipelineStage, load_pipelines
    from rex_service_kit.permits import public_key_to_verifier_key

    drifted = load_pipelines(
        REPO / "services" / "scheduler" / "pipelines",
        worker_kinds=frozenset({"analysis", "dynamic", "reverse-engineering", "validation"}),
        known_tools=frozenset({"rex-identify", "rex-extract", "yara", "syft", "binwalk"}),
    ) + (
        PipelineDefinition(
            version=1,
            name="drifted",
            trigger="pe2",
            stages=(PipelineStage(kind="reverse-engineering", tool="radare2", requires_format="pe2"),),
        ),
    )
    signing_key = generate_signing_key()
    with pytest.raises(Exception, match="radare2"):
        SkeletonRunner(
            WorkerRuntime(
                launcher=FakeLauncher(),
                verifier_keys=[public_key_to_verifier_key(signing_key)],
                broker=InMemoryBroker(),
                image="fake@sha256:" + "ab" * 32,
                allow_dev=True,
            ),
            signing_key,
            [public_key_to_verifier_key(signing_key)],
            drifted,
            EvidenceSigner.generate(),
            work_root=tmp_path,
            artifact_fetcher=lambda key: b"",
            allow_dev=True,
        )


def test_a_stage_crash_keeps_the_earlier_stages_evidence(tmp_path: Path) -> None:
    """Evidence is checkpointed per stage: a crash in stage N must not discard the
    already-signed rows of stages 1..N-1 (#268 — identify evidence was lost)."""
    signing_key = generate_signing_key()
    broker = InMemoryBroker()
    sink: list = []
    runner = _runner(
        broker,
        tmp_path,
        signing_key,
        launcher=_CrashingStageLauncher("zip"),
        evidence_sink=sink.append,
    )
    _FAKE_ARTIFACTS["projects/a/zip"] = ZIP
    with pytest.raises(RuntimeError, match="exploded"):
        _run(runner.handle_artifact_stored(_stored_message("projects/a/zip", hashlib.sha256(ZIP).hexdigest())))
    assert [row.tool_name for row in sink] == ["rex-identify"], "the identify evidence survived the stage-2 crash"


def test_shipped_pipeline_tools_are_installed_in_the_analysis_image() -> None:
    """The pipeline-to-image contract (#268): binary.json dispatched radare2/frida that
    the shipped image never installed. Every registry tool the shipped pipelines can
    dispatch must be installed by workers/analysis/Dockerfile."""
    from rex_scheduler.runner import SANDBOX_ARGV

    dockerfile_lines = (REPO / "workers" / "analysis" / "Dockerfile").read_text(encoding="utf-8").splitlines()
    image_text = "\n".join(line for line in dockerfile_lines if line.strip() and not line.lstrip().startswith("#"))
    for tool in SANDBOX_ARGV:
        if tool.startswith("rex-"):
            continue  # provided by the installed worker package (the ENTRYPOINT covers it)
        assert tool in image_text, f"registry tool {tool!r} is not installed by the analysis image"


def test_evidence_row_mirrors_the_signed_record(tmp_path: Path) -> None:
    signer = EvidenceSigner.generate()
    record = signer.sign(
        project_id=PROJECT, permit_jti=uuid.uuid4(), artifact_sha256="a" * 64, tool_name="yara", result=b"raw"
    )
    row = EvidenceRow.from_record(record)
    assert row.tool_name == "yara" and row.permit_jti == str(record.permit_jti)
    assert row.result_hash


def test_skeleton_credentials_parses_the_whole_env_file(tmp_path: Path) -> None:
    """Regression (#77, CI): the fixture's credentials() used a `len(value) == 2` filter AFTER the
    tuple unpacking, so it compared the VALUE string length to 2 and dropped every real credential
    from .env — REX_POSTGRES_USER ('rex') and all the generated passwords are longer than 2."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "rex_test_walking_skeleton", REPO / "tests" / "end-to-end" / "test_walking_skeleton.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    env = tmp_path / ".env"
    env.write_text(
        "REX_POSTGRES_USER=rex\n"
        f"REX_NATS_PASSWORD=n{secrets.token_hex(24)}\n"
        f"REX_S3_ACCESS_KEY={secrets.token_hex(10)}\n",
        encoding="utf-8",
    )
    stack = module.SkeletonStack(tmp_path, "rex-skel-regression", {})
    creds = stack.credentials()
    assert creds["REX_POSTGRES_USER"] == "rex"
    assert creds["REX_NATS_PASSWORD"].startswith("n")
    assert len(creds) == 3


def test_nats_stream_subjects_reach_every_valid_subject() -> None:
    """Regression (#77, compose E2E): the stream declared `events.*.*`, but the artifact kind is
    multi-part (events.artifact.stored.<project>) and `*` matches exactly one token — publish and
    subscribe both failed with NotFoundError. The stream must use `>` tails covering everything
    validate_subject allows."""
    from rex_service_kit.nats_broker import REX_STREAM_SUBJECTS, _matches

    samples = [
        f"events.artifact.stored.{uuid.uuid4()}",
        f"events.evidence.recorded.{uuid.uuid4()}",
        f"events.dead-letter.{uuid.uuid4()}",
        f"jobs.analysis.{uuid.uuid4()}",
        f"jobs.reverse-engineering.{uuid.uuid4()}",
    ]
    for subject in samples:
        covered = any(_matches(pattern, subject) for pattern in REX_STREAM_SUBJECTS)
        assert covered, f"{subject} is not covered by {REX_STREAM_SUBJECTS}"
        # The old 3-token shape cannot reach the multi-part kind (this is the bug being pinned).
        if subject.count(".") > 2:
            assert not _matches("events.*.*", subject)


class _FreshVolumeS3Fake(BaseHTTPRequestHandler):
    """A versitygw with no buckets yet: object PUTs answer 404 NoSuchBucket until the bucket exists."""

    protocol_version = "HTTP/1.0"
    buckets: set[str] = set()
    objects: set[str] = set()

    def do_PUT(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        parts = self.path.strip("/").split("/", 1)
        if len(parts) == 1:  # PUT /<bucket> — create bucket
            _FreshVolumeS3Fake.buckets.add(parts[0])
            self.send_response(200)
            self.end_headers()
        elif parts[0] not in _FreshVolumeS3Fake.buckets:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"<Error><Code>NoSuchBucket</Code></Error>")
        else:
            _FreshVolumeS3Fake.objects.add(self.path.strip("/"))
            self.send_response(200)
            self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        # object_exists issues HEAD (issue #251: the duplicate-id check runs it).
        if self.path.strip("/") in _FreshVolumeS3Fake.objects:
            self.send_response(200)
        else:
            self.send_response(404)
        self.end_headers()

    def log_message(self, *args) -> None:  # noqa: N802
        pass


def test_s3_put_provisions_a_missing_bucket_and_retries_once() -> None:
    """Regression (#77, compose E2E): the API uploaded into a fresh versitygw volume where no
    bucket existed; put_object answered 404 NoSuchBucket and the upload route 500'd. A fresh
    environment must be provisioned on first use: create the bucket, then retry the put once."""
    _FreshVolumeS3Fake.buckets.clear()
    _FreshVolumeS3Fake.objects.clear()
    server = HTTPServer(("127.0.0.1", 0), _FreshVolumeS3Fake)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        storage = S3Storage(f"http://127.0.0.1:{server.server_port}", "ak", "sk")
        sha = _run(storage.put_object("rex-quarantine", "projects/p/a", b"payload"))
        assert sha == hashlib.sha256(b"payload").hexdigest()
        assert "rex-quarantine" in _FreshVolumeS3Fake.buckets
    finally:
        server.shutdown()


def test_s3_stream_put_provisions_a_missing_bucket_and_retries_once() -> None:
    """The ingestion path streams into the default bucket: a fresh volume must be provisioned the
    same way put_object is (#77 compose E2E — the API's first artifact upload 500'd)."""
    _FreshVolumeS3Fake.buckets.clear()
    _FreshVolumeS3Fake.objects.clear()
    server = HTTPServer(("127.0.0.1", 0), _FreshVolumeS3Fake)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        storage = S3Storage(f"http://127.0.0.1:{server.server_port}", "ak", "sk", default_bucket="rex-quarantine")
        data = b"stream me"
        written = _run(storage.stream_put("projects/p/artifact", iter([data[:4], data[4:]]), len(data)))
        assert written == len(data)
        assert "rex-quarantine" in _FreshVolumeS3Fake.buckets
    finally:
        server.shutdown()
