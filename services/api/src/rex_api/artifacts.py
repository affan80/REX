"""Artifacts and evidence HTTP routes (issue #77 — the walking skeleton's API layer).

POST /v1/projects/{project_id}/artifacts — streamed upload (issue #50 ingestion through a
real S3Storage, rule 4: 2 GB cap, SHA-256 on the stream, rule 2: the API never parses the
bytes). A successful upload publishes ``rex.artifact.stored.v1`` on the broker (the trigger
the scheduler consumes) and exports the upload span to OTLP.

GET /v1/projects/{project_id}/evidence — the signed, append-only evidence records for one
project (issue #57), read under the per-request row-level-security scope (rule 10).
"""

from __future__ import annotations

import asyncio
import json
import tempfile
import uuid
from datetime import UTC, datetime
from typing import Annotated, Protocol
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit import ApiException
from rex_service_kit.audit import write_audit
from rex_service_kit.broker import Message, Publisher
from rex_service_kit.db import project_scope
from rex_service_kit.ingestion import ArtifactConflictError, IngestionError, ingest_artifact
from rex_service_kit.s3 import S3Error
from rex_service_kit.telemetry import endpoint_from_env, new_span_id, new_trace_id, span
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from rex_api.authorization import ProjectAuthorizer

ARTIFACT_STORED_EVENT = "rex.artifact.stored.v1"
UPLOAD_TIMEOUT_SECONDS = 3600  # 2 GB over a slow LAN; the cap, not a watch-dog, is the limit
AUDIT_ACTOR = "rex-api"  # the OIDC identity (#3) is not wired yet; the service is the actor
# Issue #273: the per-project concurrent-upload budget. Each in-flight upload
# holds one slot from authorization until the response; the next one over the
# budget is refused immediately (429) instead of multiplying resident memory.
MAX_CONCURRENT_UPLOADS_PER_PROJECT = 4
SPOOL_MAX_MEMORY_BYTES = 8 * 1024 * 1024  # the request spool rolls to disk beyond this


class AuditSink(Protocol):
    """Where the routes' audit records go (issue #270).

    The default sink is the API's own database (append-only ``api.audit_log`` under
    FORCE RLS, migration 0008). Tests may inject an in-memory sink to stay DB-free
    while still asserting that every authorized action left a trail.
    """

    async def write(self, project_id: UUID, action: str, result: str, detail: dict) -> None: ...


class DatabaseAuditSink:
    """Writes audit records to ``api.audit_log`` in the project's row-level scope.

    ADR-0009 condition 5 / B1-5: a request whose audit record cannot be written is
    refused — a failure here propagates and the route never completes unaudited.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def write(self, project_id: UUID, action: str, result: str, detail: dict) -> None:
        async with self._engine.begin() as connection:
            async with project_scope(connection, project_id):
                await write_audit(
                    connection,
                    actor=AUDIT_ACTOR,
                    action=action,
                    project_id=project_id,
                    result=result,
                    detail=detail,
                )


class ArtifactUploaded(BaseModel):
    """The response body of a successful upload."""

    artifact_id: str
    project_id: UUID
    sha256: str
    size: int
    storage_key: str


class EvidenceOut(BaseModel):
    """One signed evidence record as the API returns it (signature bytes are hex)."""

    evidence_id: UUID
    project_id: UUID
    permit_jti: UUID
    artifact_sha256: str
    tool_name: str
    result_hash: str
    signed_at: int
    signature: str
    signer_kid: str


class SpooledBody:
    """A re-iterable request body spooled to a disk-backed temp file (issue #273).

    Chunks are written into a ``SpooledTemporaryFile`` that rolls to disk beyond
    ``SPOOL_MAX_MEMORY_BYTES`` — resident memory stays bounded no matter how
    large the upload is (the old implementation accumulated every chunk in a
    RAM list). ``ingest_artifact`` iterates the stream once to hash it, then
    hands the SAME object to ``stream_put`` — so this object must yield a fresh
    iterator on every ``__iter__``/``__aiter__`` (each pass seeks the spool back
    to the start).
    """

    def __init__(self, spool: tempfile.SpooledTemporaryFile) -> None:
        self._spool = spool

    @property
    def rolled(self) -> bool:
        """True once the spool rolled to disk (memory is no longer growing)."""
        return bool(getattr(self._spool, "_rolled", False))

    def __iter__(self):
        self._spool.seek(0)
        while True:
            chunk = self._spool.read(1024 * 1024)
            if not chunk:
                break
            yield chunk

    def __aiter__(self):
        async def gen():
            self._spool.seek(0)
            while True:
                chunk = self._spool.read(1024 * 1024)
                if not chunk:
                    break
                yield chunk

        return gen()

    def close(self) -> None:
        """Close (and thereby delete) the temp file — called on every path."""
        try:
            self._spool.close()
        except OSError:
            pass


def artifacts_router(
    engine: AsyncEngine,
    broker: Publisher,
    storage,
    authorizer: ProjectAuthorizer,
    otel_endpoint: str | None = None,
    audit_sink: AuditSink | None = None,
) -> APIRouter:
    """The artifact upload + evidence view routes.

    ``storage`` is a StreamingStorage (the real S3Storage in prod); ``broker`` is the
    real NatsBroker in prod and the in-memory fake in tests. ``authorizer`` is the same
    ``ProjectAuthorizer`` the notes routes use (issue #262): a request that is not
    authenticated or not allowed is refused before the body is read, before storage and
    the broker are touched, and before any database statement runs.
    """

    audit: AuditSink = audit_sink or DatabaseAuditSink(engine)
    router = APIRouter(tags=["artifacts"])
    # Issue #273: per-project concurrent-upload slots. The registry and its lock
    # live with the router; a project's slots are held only while an upload is
    # in flight, so finished uploads free their slot immediately.
    upload_slots: dict[UUID, asyncio.Semaphore] = {}
    upload_slots_lock = asyncio.Lock()

    @router.post(
        "/v1/projects/{project_id}/artifacts",
        status_code=201,
        response_model=ArtifactUploaded,
        name="upload_artifact",
        summary="Upload an artifact (streamed, 2 GB cap, SHA-256 on the stream)",
        # The body is streamed raw (request.stream()), so FastAPI cannot infer it:
        # declare the octet-stream body in the contract explicitly (issue #269) —
        # the generated CLI client and every SDK build requests from this document.
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}},
            }
        },
    )
    async def upload_artifact(
        project_id: UUID,
        request: Request,
        # The artifact identity headers are part of the published contract (issue #269):
        # declaring them as parameters puts them in the OpenAPI document the CLI and SDKs
        # are generated from, instead of an invisible request.headers.get() read.
        x_rex_artifact_id: Annotated[str | None, Header(alias="x-rex-artifact-id")] = None,
        x_rex_filename: Annotated[str | None, Header(alias="x-rex-filename")] = None,
    ) -> object:
        try:
            await authorizer.authorize(request, project_id, "artifact.ingest")
        except ApiException as exc:
            # The refusal itself is audited (issue #270); if the audit write fails the
            # request is still refused (B1-5) - the exception below propagates.
            await audit.write(project_id, "artifact.ingest", "deny", {"status": exc.status_code})
            raise
        artifact_id = x_rex_artifact_id or request.query_params.get("artifact_id")
        if not artifact_id:
            return JSONResponse(status_code=400, content={"detail": "the x-rex-artifact-id header is required"})
        declared_filename = x_rex_filename or "artifact"

        # Issue #273: take one of the project's upload slots before any byte is
        # read. A refused (429) request has not spooled anything and holds no
        # memory beyond the route itself. The slot is held for the whole upload
        # (spool + storage write) and released in ``finally`` on every path.
        async with upload_slots_lock:
            slot = upload_slots.setdefault(project_id, asyncio.Semaphore(MAX_CONCURRENT_UPLOADS_PER_PROJECT))
        if slot.locked():  # all MAX_CONCURRENT_UPLOADS_PER_PROJECT slots busy
            await audit.write(
                project_id,
                "artifact.ingest",
                "refused",
                {"reason": "upload_budget_exceeded", "limit": MAX_CONCURRENT_UPLOADS_PER_PROJECT},
            )
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "upload_budget_exceeded",
                    "message": f"the project already has {MAX_CONCURRENT_UPLOADS_PER_PROJECT} uploads in flight",
                },
            )
        await slot.acquire()
        try:
            return await _upload_body(
                request,
                project_id,
                artifact_id,
                declared_filename,
                storage=storage,
                broker=broker,
                audit=audit,
                otel_endpoint=otel_endpoint,
            )
        finally:
            slot.release()

    async def _upload_body(
        request: Request,
        project_id: UUID,
        artifact_id: str,
        declared_filename: str,
        *,
        storage,
        broker: Publisher,
        audit: AuditSink,
        otel_endpoint: str | None,
    ) -> object:
        # Spool the body to a disk-backed temp file (bounded memory, issue #273),
        # then hand a re-iterable view to ingestion: one pass hashes it (rule 4),
        # the second uploads it to object storage. The spool is closed on every
        # path — a failed upload must not leak the temp file.
        spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_MAX_MEMORY_BYTES)
        total = 0
        content_length = int(request.headers.get("content-length") or 0)
        try:
            async for chunk in request.stream():
                total += len(chunk)
                if content_length and total > content_length:
                    return JSONResponse(
                        status_code=400, content={"detail": "body longer than the declared content-length"}
                    )
                spool.write(chunk)
            body = SpooledBody(spool)
        except BaseException:
            spool.close()
            raise

        trace_id, parent_span = new_trace_id(), new_span_id()
        try:
            with span(
                "rex.upload_artifact",
                otel_endpoint if otel_endpoint is not None else endpoint_from_env(),
                trace_id=trace_id,
                parent_id=None,
                service="rex-api",
                attributes={
                    "rex.project_id": str(project_id),
                    "http.method": "POST",
                    "http.route": "/v1/projects/{project_id}/artifacts",
                },
            ) as upload_span:
                try:
                    ingested = await asyncio.wait_for(
                        ingest_artifact(
                            project_id, artifact_id, body, content_length or total, declared_filename, storage
                        ),
                        timeout=UPLOAD_TIMEOUT_SECONDS,
                    )
                except IngestionError as exc:
                    upload_span["error"] = repr(exc)
                    await audit.write(project_id, "artifact.ingest", "failure", {"error": str(exc)})
                    return JSONResponse(status_code=413, content={"detail": str(exc)})
                except ArtifactConflictError as exc:
                    # Issue #251: a repeated artifact id would rewrite the object the evidence
                    # chain attests — refused with 409, the stored bytes stay untouched.
                    upload_span["error"] = repr(exc)
                    await audit.write(project_id, "artifact.ingest", "failure", {"error": str(exc)})
                    return JSONResponse(status_code=409, content={"detail": str(exc)})
                except S3Error as exc:
                    # Issue #274: an infrastructure failure is a 502 with the request id in
                    # the canonical envelope — not a 500 internal_error.
                    upload_span["error"] = repr(exc)
                    await audit.write(project_id, "artifact.ingest", "failure", {"error": "storage unavailable"})
                    raise ApiException(502, "storage_unavailable", "the artifact storage rejected the upload") from exc
                except ValueError as exc:
                    # Issue #274: a malformed artifact id (traversal, empty/'.'/'..'
                    # segments) is the caller's fault — 422 invalid_request, not a 500.
                    upload_span["error"] = repr(exc)
                    await audit.write(project_id, "artifact.ingest", "failure", {"error": str(exc)})
                    raise ApiException(422, "invalid_request", str(exc)) from exc

                upload_span["attributes"]["rex.artifact.sha256"] = ingested.sha256
                envelope = EventEnvelope(
                    id=uuid.uuid4(),
                    type=ARTIFACT_STORED_EVENT,
                    occurred_at=datetime.now(tz=UTC),
                    project_id=project_id,
                    data={
                        "artifact_id": ingested.artifact_id,
                        "sha256": ingested.sha256,
                        "size": ingested.size,
                        "storage_key": ingested.storage_key,
                        # Trace context as data (never a secret): the analysis runner joins this trace.
                        "trace_id": trace_id,
                        "span_id": parent_span,
                    },
                )
                await broker.publish(Message.from_envelope(f"events.artifact.stored.{project_id}", envelope))

            await audit.write(
                project_id,
                "artifact.ingest",
                "success",
                {"artifact_id": ingested.artifact_id, "sha256": ingested.sha256, "size": ingested.size},
            )

            return ArtifactUploaded(
                artifact_id=ingested.artifact_id,
                project_id=ingested.project_id,
                sha256=ingested.sha256,
                size=ingested.size,
                storage_key=ingested.storage_key,
            )
        finally:
            # Issue #273: the disk-backed spool is closed on every path — a
            # failed or refused upload never leaks the temp file.
            body.close()

    @router.get(
        "/v1/projects/{project_id}/evidence",
        response_model=list[EvidenceOut],
        name="list_evidence",
        summary="The project's signed evidence records, oldest last",
    )
    async def list_evidence(project_id: UUID, request: Request) -> list[EvidenceOut]:
        try:
            await authorizer.authorize(request, project_id, "evidence.read")
        except ApiException as exc:
            await audit.write(project_id, "evidence.read", "deny", {"status": exc.status_code})
            raise
        async with engine.connect() as connection:
            async with connection.begin():
                async with project_scope(connection, project_id) as scoped:
                    result = await scoped.execute(
                        text(
                            "SELECT evidence_id, project_id, permit_jti, artifact_sha256, tool_name, "
                            "result_hash, signed_at, signature, signer_kid "
                            "FROM api.evidence WHERE project_id = :project_id ORDER BY signed_at, evidence_id"
                        ),
                        {"project_id": str(project_id)},
                    )
                    rows = result.all()
                    # The read itself is audited, in the same transaction (issue #270).
                    await write_audit(
                        scoped,
                        actor=AUDIT_ACTOR,
                        action="evidence.read",
                        project_id=project_id,
                        result="success",
                        detail={"records": len(rows)},
                    )
        return [
            EvidenceOut(
                evidence_id=row[0],
                project_id=row[1],
                permit_jti=row[2],
                artifact_sha256=row[3],
                tool_name=row[4],
                result_hash=row[5],
                signed_at=row[6],
                signature=bytes(row[7]).hex(),
                signer_kid=row[8],
            )
            for row in rows
        ]

    return router


def verify_evidence_signature(record: EvidenceOut, public_key_pem: bytes) -> bool:
    """Verify one returned record against the evidence signer's public key (rule 11).

    The signature covers the canonical payload of the record (issue #57): everything
    except the signature itself, JSON with sorted keys — byte-identical to what
    ``EvidenceSigner`` signs.
    """
    payload = json.dumps(
        {
            "evidence_id": str(record.evidence_id),
            "project_id": str(record.project_id),
            "permit_jti": str(record.permit_jti),
            "artifact_sha256": record.artifact_sha256,
            "tool_name": record.tool_name,
            "result_hash": record.result_hash,
            "signed_at": record.signed_at,
            "signer_kid": record.signer_kid,
        },
        sort_keys=True,
    ).encode("utf-8")
    key = serialization.load_pem_public_key(public_key_pem)
    assert isinstance(key, Ed25519PublicKey)
    try:
        key.verify(bytes.fromhex(record.signature), payload)
        return True
    except Exception:  # noqa: BLE001 - invalid signatures are a False, not an error
        return False


__all__ = [
    "ARTIFACT_STORED_EVENT",
    "AuditSink",
    "DatabaseAuditSink",
    "ArtifactUploaded",
    "EvidenceOut",
    "SpooledBody",
    "artifacts_router",
    "verify_evidence_signature",
]
