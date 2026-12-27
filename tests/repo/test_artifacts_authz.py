"""The artifacts/evidence routes enforce authorization before any side effect (issue #262).

The upload route and the evidence view are the pipeline's front door: without an
authorizer any network caller could store artifacts into any project, drive the whole
downstream pipeline, and read its signed evidence chain (the assessment's finding #262).
This pins the fix: the authorizer runs first and a deny (401/403) happens before the
storage backend, the broker, or the database are touched — the same enforcement point
and the same error contract as the notes routes.
"""

from __future__ import annotations

import asyncio
import uuid
from asyncio import QueueEmpty
from uuid import UUID

from fastapi import Request
from fastapi.testclient import TestClient
from rex_api.app import create_api
from rex_api.artifacts import AuditSink
from rex_api.settings import ApiSettings
from rex_service_kit import ApiException
from rex_service_kit.broker import InMemoryBroker

PROJECT = uuid.UUID("00000000-0000-4000-8000-00000000000a")
OTHER_PROJECT = uuid.UUID("00000000-0000-4000-8000-00000000000b")


class _FakeStorage:
    def __init__(self) -> None:
        self.stored: dict[str, bytes] = {}

    async def stream_put(self, key: str, stream, expected_size: int) -> int:
        chunks = [chunk for chunk in stream]
        self.stored[key] = b"".join(chunks)
        return len(self.stored[key])

    async def object_exists(self, bucket: str, key: str) -> bool:  # noqa: ARG002
        return key in self.stored


class RecordingAuditSink:
    """In-memory audit sink: records every write so tests can assert the trail (#270)."""

    def __init__(self) -> None:
        self.records: list[tuple[UUID, str, str, dict]] = []

    async def write(
        self, project_id: UUID, action: str, result: str, detail: dict, **_: object
    ) -> None:
        self.records.append((project_id, action, result, detail))


class RecordingAuthorizer:
    """Records what it was asked; allow/deny is configurable per action and per project."""

    def __init__(
        self,
        *,
        deny: set[str] | None = None,
        unauthorized: set[str] | None = None,
        allowed_projects: set[UUID] | None = None,
    ) -> None:
        self.asked: list[tuple[UUID, str]] = []
        self._deny = deny or set()
        self._unauthorized = unauthorized or set()
        self._allowed_projects = allowed_projects

    async def authorize(self, request: Request, project_id: UUID, action: str, **_: object) -> None:  # noqa: ARG002
        self.asked.append((project_id, action))
        if action in self._unauthorized:
            raise ApiException(401, "unauthorized", "Sign in to REX to use the API.")
        if self._allowed_projects is not None and project_id not in self._allowed_projects:
            raise ApiException(403, "forbidden", "You are not allowed to do that.")
        if action in self._deny:
            raise ApiException(403, "forbidden", "You are not allowed to do that.")


def _settings() -> ApiSettings:
    return ApiSettings(
        postgres_host="127.0.0.1", postgres_port=1, postgres_user="u", postgres_password="p", postgres_db="d"
    )


def _client(
    storage: _FakeStorage,
    authorizer,
    audit: AuditSink | None = None,
    settings: ApiSettings | None = None,
) -> TestClient:
    """`settings=None` keeps the legacy fake DSN for tests whose refusal paths never
    reach the database; issue #345 gave every ALLOWED upload a legitimate DB leg
    (the archived read-only gate), so those tests pass the real `api_settings`."""
    return TestClient(
        create_api(settings or _settings(), authorizer, broker=InMemoryBroker(), storage=storage, audit_sink=audit)
    )


def test_upload_and_evidence_are_denied_by_the_default_deny_all() -> None:
    """With no configured authorizer (DenyAll), the pipeline front door stays shut - and the refusals are audited."""
    storage = _FakeStorage()
    audit = RecordingAuditSink()
    client = _client(storage, None, audit)
    upload = client.post(
        f"/v1/projects/{PROJECT}/artifacts", content=b"\x7fELF", headers={"x-rex-artifact-id": "art-1"}
    )
    assert (upload.status_code, upload.json()["code"]) == (403, "forbidden")
    evidence = client.get(f"/v1/projects/{PROJECT}/evidence")
    assert (evidence.status_code, evidence.json()["code"]) == (403, "forbidden")
    assert storage.stored == {}
    assert [(action, result) for _, action, result, _ in audit.records] == [
        ("artifact.ingest", "deny"),
        ("evidence.read", "deny"),
    ]


def test_a_denied_upload_touches_neither_storage_nor_broker() -> None:
    broker = InMemoryBroker()
    storage = _FakeStorage()
    authorizer = RecordingAuthorizer(deny={"artifact.ingest"})
    audit = RecordingAuditSink()
    client = TestClient(create_api(_settings(), authorizer, broker=broker, storage=storage, audit_sink=audit))

    upload = client.post(
        f"/v1/projects/{PROJECT}/artifacts", content=b"\x7fELF", headers={"x-rex-artifact-id": "art-1"}
    )
    assert upload.status_code == 403

    assert storage.stored == {}
    events = asyncio.run(broker.subscribe(f"events.artifact.stored.{PROJECT}"))
    try:
        events.get_nowait()
        raise AssertionError("a denied upload must not publish the stored event")
    except QueueEmpty:
        pass


def test_an_allowed_upload_authorizes_and_leaves_an_audit_trail(api_settings) -> None:
    storage = _FakeStorage()
    authorizer = RecordingAuthorizer()  # allows everything it is asked
    audit = RecordingAuditSink()
    with _client(storage, authorizer, audit, settings=api_settings) as client:
        upload = client.post(
            f"/v1/projects/{PROJECT}/artifacts", content=b"\x7fELF benign", headers={"x-rex-artifact-id": "art-1"}
        )
    assert upload.status_code == 201, upload.text

    asked = {(project, action) for project, action in authorizer.asked}
    assert (PROJECT, "artifact.ingest") in asked
    assert [(action, result) for _, action, result, _ in audit.records] == [("artifact.ingest", "success")]


def test_a_repeated_artifact_id_is_a_409_not_a_silent_overwrite(api_settings) -> None:
    """Issue #251: re-uploading the same artifact id must not rewrite the stored object.

    A silent overwrite splits the evidence chain: evidence signed against the previous
    bytes attests a hash whose object no longer exists under that key. The second upload
    is refused with 409 and the first bytes stay untouched.
    """
    storage = _FakeStorage()
    authorizer = RecordingAuthorizer()
    audit = RecordingAuditSink()
    with _client(storage, authorizer, audit, settings=api_settings) as client:
        first = client.post(
            f"/v1/projects/{PROJECT}/artifacts", content=b"original bytes", headers={"x-rex-artifact-id": "art-dup"}
        )
        second = client.post(
            f"/v1/projects/{PROJECT}/artifacts", content=b"TAMPERED bytes", headers={"x-rex-artifact-id": "art-dup"}
        )
    assert first.status_code == 201, first.text
    assert second.status_code == 409, second.text
    assert second.json()["code"] == "artifact_conflict"
    assert "already exists" in second.json()["message"]

    # The original object is intact and the refused re-upload is audited.
    key = f"projects/{PROJECT}/art-dup"
    assert storage.stored[key] == b"original bytes"
    assert [(action, result) for _, action, result, _ in audit.records] == [
        ("artifact.ingest", "success"),
        ("artifact.ingest", "failure"),
    ]


def test_the_contract_declares_every_status_the_upload_route_can_return() -> None:
    """Issue #418: the published document is the only thing a client may build on —
    every status the upload path can produce is declared on the operation with the
    ApiError envelope, including the runtime statuses the audit found undocumented
    (the #251 conflict, the #273 budget, the #274 storage failure). Runs without the
    stack: `app.openapi()` only inspects signatures.
    """
    app = create_api(_settings(), RecordingAuthorizer(), broker=InMemoryBroker(), storage=_FakeStorage())
    responses = app.openapi()["paths"]["/v1/projects/{project_id}/artifacts"]["post"]["responses"]
    assert set(responses) == {"201", "400", "403", "409", "413", "422", "429", "500", "502", "504"}
    for status in ("400", "403", "409", "413", "422", "429", "500", "502", "504"):
        ref = responses[status]["content"]["application/json"]["schema"]["$ref"]
        assert ref == "#/components/schemas/ApiError", f"{status} must document the ApiError envelope"


def test_upload_refusals_speak_the_canonical_error_envelope() -> None:
    """Issue #418: a refusal body is ApiError {code, message, request_id} — never a bare
    {"detail": ...} JSONResponse. The missing-identity refusal happens before any
    storage/database touch, so the fake DSN is fine here.
    """
    client = _client(_FakeStorage(), RecordingAuthorizer(), RecordingAuditSink())
    missing = client.post(f"/v1/projects/{PROJECT}/artifacts", content=b"bytes")
    assert missing.status_code == 400, missing.text
    body = missing.json()
    assert body["code"] == "missing_artifact_identity"
    assert body["message"] == "the x-rex-artifact-id header is required"
    assert "request_id" in body
    assert missing.headers.get("x-request-id")


def test_a_malformed_artifact_id_is_a_422_not_a_500() -> None:
    """Issue #274: a hostile '..' probe is a client error (422), not a server fault.

    The assessment showed x-rex-artifact-id: a/../b surfacing as 500 internal_error
    with an unhandled_error event every probe — a scriptable 500 storm.
    """
    client = _client(_FakeStorage(), RecordingAuthorizer(), RecordingAuditSink())
    response = client.post(
        f"/v1/projects/{PROJECT}/artifacts",
        content=b"payload",
        headers={"x-rex-artifact-id": "a/../b"},
    )
    assert response.status_code == 422, response.text
    body = response.json()
    assert body["code"] == "invalid_request"
    assert "request_id" in body
    assert response.headers.get("x-request-id")


def test_a_double_slash_artifact_id_is_rejected() -> None:
    """'a//b' must not produce an ambiguous double-slash object key (issue #274)."""
    client = _client(_FakeStorage(), RecordingAuthorizer(), RecordingAuditSink())
    response = client.post(
        f"/v1/projects/{PROJECT}/artifacts",
        content=b"payload",
        headers={"x-rex-artifact-id": "a//b"},
    )
    assert response.status_code == 422, response.text
    assert response.json()["code"] == "invalid_request"


def test_a_dot_segment_artifact_id_is_rejected() -> None:
    """'./probe' passed validation and reached S3 before the fix (issue #274)."""
    client = _client(_FakeStorage(), RecordingAuthorizer(), RecordingAuditSink())
    response = client.post(
        f"/v1/projects/{PROJECT}/artifacts",
        content=b"payload",
        headers={"x-rex-artifact-id": "./probe"},
    )
    assert response.status_code == 422, response.text


def test_a_storage_failure_is_a_502_with_the_request_id(api_settings) -> None:
    """Issue #274: S3 infrastructure errors are 502 bad gateway, not 500 internal_error."""
    from rex_service_kit.s3 import S3Error

    class _BrokenStorage:
        async def stream_put(self, key: str, stream, expected_size: int) -> int:  # noqa: ARG002
            raise S3Error("stream put: status 503 from the backend")

        async def object_exists(self, bucket: str, key: str) -> bool:  # noqa: ARG002
            return False

    audit = RecordingAuditSink()
    client = _client(_BrokenStorage(), RecordingAuthorizer(), audit, settings=api_settings)
    response = client.post(
        f"/v1/projects/{PROJECT}/artifacts",
        content=b"payload",
        headers={"x-rex-artifact-id": "art-s3"},
    )
    assert response.status_code == 502, response.text
    body = response.json()
    assert body["code"] == "storage_unavailable"
    assert "request_id" in body
    # The refusal is in the audit trail.
    assert any(record[2] == "failure" for record in audit.records)


def test_a_fresh_artifact_id_after_a_conflict_stores_normally(api_settings) -> None:
    """The 409 is scoped to the reused id: a NEW id in the same project uploads fine."""
    storage = _FakeStorage()
    with _client(storage, RecordingAuthorizer(), RecordingAuditSink(), settings=api_settings) as client:
        first = client.post(
            f"/v1/projects/{PROJECT}/artifacts", content=b"original bytes", headers={"x-rex-artifact-id": "art-a"}
        )
        second = client.post(
            f"/v1/projects/{PROJECT}/artifacts", content=b"other bytes", headers={"x-rex-artifact-id": "art-b"}
        )
    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text


def test_the_same_artifact_id_in_another_project_is_not_a_conflict(api_settings) -> None:
    """Ids are project-scoped: the same id in a different project must upload fine."""
    storage = _FakeStorage()
    with _client(storage, RecordingAuthorizer(), RecordingAuditSink(), settings=api_settings) as client:
        first = client.post(
            f"/v1/projects/{PROJECT}/artifacts", content=b"original bytes", headers={"x-rex-artifact-id": "art-scope"}
        )
        other = client.post(
            f"/v1/projects/{OTHER_PROJECT}/artifacts",
            content=b"other bytes",
            headers={"x-rex-artifact-id": "art-scope"},
        )
    assert first.status_code == 201, first.text
    assert other.status_code == 201, other.text


def test_the_evidence_view_refuses_before_touching_the_database() -> None:
    """A deny happens before engine.connect: no database round trip on a refused read.

    The engine points at a closed port; if the route connected before authorizing,
    this test would fail with ConnectionRefusedError instead of the clean 403.
    """
    client = _client(_FakeStorage(), RecordingAuthorizer(deny={"evidence.read"}), RecordingAuditSink())
    evidence = client.get(f"/v1/projects/{PROJECT}/evidence")
    assert (evidence.status_code, evidence.json()["code"]) == (403, "forbidden")


def test_a_wrong_project_is_refused_before_the_body_is_read() -> None:
    """A token bound to project A cannot upload into project B: 403, nothing stored."""
    storage = _FakeStorage()
    client = _client(storage, RecordingAuthorizer(allowed_projects={PROJECT}), RecordingAuditSink())
    response = client.post(
        f"/v1/projects/{OTHER_PROJECT}/artifacts", content=b"\x7fELF", headers={"x-rex-artifact-id": "art-1"}
    )
    assert (response.status_code, response.json()["code"]) == (403, "forbidden")
    assert storage.stored == {}


def test_an_unauthorized_request_never_reaches_storage() -> None:
    storage = _FakeStorage()
    client = _client(
        storage, RecordingAuthorizer(unauthorized={"artifact.ingest", "evidence.read"}), RecordingAuditSink()
    )
    upload = client.post(
        f"/v1/projects/{PROJECT}/artifacts", content=b"\x7fELF", headers={"x-rex-artifact-id": "art-1"}
    )
    assert (upload.status_code, upload.json()["code"]) == (401, "unauthorized")
    evidence = client.get(f"/v1/projects/{PROJECT}/evidence")
    assert (evidence.status_code, evidence.json()["code"]) == (401, "unauthorized")
    assert storage.stored == {}
