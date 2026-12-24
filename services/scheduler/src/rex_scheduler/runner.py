"""The analysis runner (issue #77): artifact.stored -> identify -> pipeline -> evidence.

The walking skeleton's conductor. It consumes ``rex.artifact.stored.v1`` from the broker,
stages the artifact bytes, and runs the pipeline stages through the real worker runtime
(permit-verified sandbox jobs, issue #54): identification (#51) first, then every stage of
the pipeline matching the identified format (YARA, Syft, extraction). Each tool result is
signed into the append-only evidence store (issue #57) with the permit's real jti (B3-3).

Every stage emits an OTLP span on the artifact's trace — the trace id the API's upload
span started, carried as data in the event envelope (never a secret) — so the whole
slice is visible as one trace across services.

What it never does: hold tool output raw (rule 1 — only the hash leaves the runtime),
skip permit verification (rule 3: the runtime verifies before launching), or sign
evidence without a real tool result (rule 8).
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

import asyncpg
from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit.broker import Message
from rex_service_kit.evidence import EvidenceSigner
from rex_service_kit.permits import SigningKey, issue_permit, verify_permit
from rex_service_kit.telemetry import endpoint_from_env, span
from rex_tool_adapters import ToolVersion
from rex_worker_runtime.worker import ToolResult, WorkerJob, WorkerRuntime

from rex_scheduler.pipelines import (
    ANY_FORMAT,
    PipelineDefinition,
    PipelineError,
    pipeline_for,
)
from rex_scheduler.scheduler import PERMIT_LIFETIME_SECONDS

ARTIFACT_STORED_EVENT = "rex.artifact.stored.v1"
EVIDENCE_RECORDED_EVENT = "rex.evidence.recorded.v1"

# The sandbox argv registry (issue #268): the single source of truth mapping a
# pipeline stage's tool to the command the sandbox runs. A pipeline stage whose
# tool is missing here fails `validate_pipelines` — the scheduler refuses to
# start on that drift, instead of crashing the whole slice mid-flight after
# earlier stages already spent permits. The pipeline-to-image half of the
# contract is pinned by a repo test: every registry tool is installed by
# workers/analysis/Dockerfile (the input mount is /rex/input, rule 5).
SANDBOX_ARGV: dict[str, list[str]] = {
    "rex-identify": ["rex-identify", "/rex/input"],
    "rex-extract": ["rex-extract", "/rex/input"],
    "yara": ["yara", "-r", "-w", "/rex/input/rules.yar", "/rex/input"],
    "syft": ["syft", "scan", "dir:/rex/input", "--output", "json"],
    "binwalk": ["binwalk", "/rex/input/sample.bin"],
}


def validate_pipelines(pipelines: tuple[PipelineDefinition, ...]) -> None:
    """Fail fast when a pipeline dispatches a tool the runner cannot launch (#268).

    Names every unmapped tool, so one drift report lists the whole gap between the
    pipeline definitions and the runner's dispatch table.
    """
    unmapped: dict[str, list[str]] = {}
    for definition in pipelines:
        for stage in definition.stages:
            if stage.tool not in SANDBOX_ARGV:
                unmapped.setdefault(stage.tool, []).append(definition.name)
    if unmapped:
        detail = ", ".join(f"{tool!r} (pipeline {', '.join(names)})" for tool, names in sorted(unmapped.items()))
        raise PipelineError(f"no sandbox argv for tool(s): {detail} — fix the pipeline or extend SANDBOX_ARGV")


@dataclass(frozen=True)
class JobOutcome:
    """One stage's result plus the permit jti it ran under (the evidence link, B3-3)."""

    result: ToolResult
    permit_jti: UUID


@dataclass(frozen=True)
class EvidenceRow:
    """One evidence record to persist (fields mirror the api.evidence columns)."""

    evidence_id: str
    project_id: str
    permit_jti: str
    artifact_sha256: str
    tool_name: str
    result_hash: str
    signed_at: int
    signature: bytes
    signer_kid: str

    @classmethod
    def from_record(cls, record) -> EvidenceRow:  # noqa: ANN001 - EvidenceRecord from the kit
        return cls(
            evidence_id=str(record.evidence_id),
            project_id=str(record.project_id),
            permit_jti=str(record.permit_jti),
            artifact_sha256=record.artifact_sha256,
            tool_name=record.tool_name,
            result_hash=record.result_hash,
            signed_at=record.signed_at,
            signature=record.signature,
            signer_kid=record.signer_kid,
        )


class SkeletonRunner:
    """Drives the walking skeleton slice for one artifact, stage by stage."""

    def __init__(
        self,
        runtime: WorkerRuntime,
        signing_key: SigningKey,
        verifier_keys: list,
        pipelines: tuple[PipelineDefinition, ...],
        signer: EvidenceSigner,
        *,
        work_root: Path,
        artifact_fetcher,
        rules: bytes = b"",
        otel_endpoint: str | None = None,
        evidence_dsn: str = "",
        evidence_sink=None,
        allow_dev: bool = False,
    ) -> None:
        # Issue #268: the drift between the pipeline definitions and the dispatch
        # table must abort startup, not the slice — a stage the runner cannot
        # launch otherwise surfaces only when an artifact finally triggers it.
        validate_pipelines(pipelines)
        self._runtime = runtime
        self._signing_key = signing_key
        self._verifier_keys = verifier_keys
        self._pipelines = pipelines
        self._signer = signer
        self._work_root = work_root
        self._fetch_artifact = artifact_fetcher  # (storage_key) -> bytes; the S3 client in prod
        self.rules = rules
        self._otel = otel_endpoint if otel_endpoint is not None else endpoint_from_env()
        self._evidence_dsn = evidence_dsn
        # Issue #268: evidence is checkpointed the moment it is signed. `evidence_sink`
        # (tests/alternative sinks) replaces the default database writer.
        self._evidence_sink = evidence_sink
        # Issue #266: the runner re-verifies each permit before launching a job; the
        # default is the production path. Dev key wiring (tests) opts in explicitly.
        self._allow_dev = allow_dev
        # Issue #263: per-artifact idempotency. A replayed `rex.artifact.stored.v1`
        # envelope (fresh envelope id, same artifact) must not re-run the whole slice;
        # the database's UNIQUE permit_jti (migration 0007) backs this up at rest.
        self._analyzed: set[tuple[UUID, str]] = set()
        self._analyzed_lock = asyncio.Lock()

    # --- broker handler --------------------------------------------------------------------------------

    async def handle_artifact_stored(self, message: Message) -> list[EvidenceRow]:
        """Run the whole slice for one uploaded artifact, checkpointing evidence per stage.

        Each row is persisted the moment it is signed (issue #268): a crash in a later
        stage no longer discards the earlier stages' signed results. Returns the evidence
        rows (the broker callback path ignores the return; the walking-skeleton glue
        tests and the worker path consume it directly). A repeated
        (project_id, artifact_sha256) is a replay: skipped, returning no rows.
        """
        envelope = EventEnvelope.model_validate_json(message.payload)
        if envelope.type != ARTIFACT_STORED_EVENT:
            return []
        data = envelope.data
        trace_id = int(data.get("trace_id") or 0) or None
        parent_id = int(data.get("span_id") or 0) or None
        project_id = envelope.project_id
        sha256 = str(data["sha256"])
        async with self._analyzed_lock:
            if (project_id, sha256) in self._analyzed:
                return []
            self._analyzed.add((project_id, sha256))
        storage_key = str(data["storage_key"])
        # The artifact bytes come from object storage via the injected fetcher — the event
        # carries the address, never the payload.
        artifact_bytes = await asyncio.to_thread(self._fetch_artifact, storage_key)

        with span(
            "rex.analyze",
            self._otel,
            trace_id=trace_id,
            parent_id=parent_id,
            service="rex-analysis",
            attributes={"rex.project_id": str(project_id), "rex.artifact.sha256": sha256},
        ) as analyze_span:
            rows = await self._run_slice(project_id, sha256, artifact_bytes, trace_id, parent_id)
            analyze_span["attributes"]["rex.evidence.count"] = len(rows)
        return rows

    async def _checkpoint(self, row: EvidenceRow) -> None:
        """Persist one evidence row immediately after signing (issue #268).

        The default sink is the evidence database (each row in its own transaction,
        carrying its permit-issue audit record); an injected sink replaces it wholesale.
        """
        if self._evidence_sink is not None:
            self._evidence_sink(row)
            return
        if self._evidence_dsn:
            await asyncio.to_thread(self.persist_evidence, [row], self._evidence_dsn)

    # --- the slice -------------------------------------------------------------------------------------

    async def _run_slice(
        self, project_id: UUID, sha256: str, artifact_bytes: bytes, trace_id: int | None, parent_id: int | None
    ) -> list[EvidenceRow]:
        """Identify, then run the matching pipeline's stages, signing every result."""
        identify_pipeline = pipeline_for(self._pipelines, ANY_FORMAT)
        identify_stage = identify_pipeline.stages[0]

        with span(
            "rex.identify", self._otel, trace_id=trace_id, parent_id=parent_id, service="rex-analysis"
        ) as identify_span:
            outcome = await self._run_job(
                project_id,
                sha256,
                job_id=f"{identify_pipeline.name}-0-{sha256[:12]}",
                tool=identify_stage.tool,
                argv=[identify_stage.tool, "/rex/input"],
                artifact_bytes=artifact_bytes,
            )
            identify_span["attributes"]["rex.job.exit_code"] = outcome.result.exit_code
            formats = [str(f.get("format")) for f in outcome.result.findings if isinstance(f, dict) and f.get("format")]
            identified = formats[0] if formats else "unknown"
            identify_span["attributes"]["rex.identified.format"] = identified

        rows: list[EvidenceRow] = [self._sign_evidence(project_id, sha256, outcome, trace_id, parent_id)]
        await self._checkpoint(rows[0])
        for definition in self._pipelines:
            if definition.trigger != identified:
                continue
            for index, stage in enumerate(definition.stages):
                if stage.tool == identify_stage.tool:
                    continue  # already ran above
                if stage.requires_format is not None and stage.requires_format != identified:
                    continue
                with span(
                    f"rex.tool.{stage.tool}",
                    self._otel,
                    trace_id=trace_id,
                    parent_id=parent_id,
                    service="rex-analysis",
                    attributes={"rex.tool": stage.tool, "rex.pipeline": definition.name},
                ) as tool_span:
                    outcome = await self._run_job(
                        project_id,
                        sha256,
                        job_id=f"{definition.name}-{index}-{sha256[:12]}",
                        tool=stage.tool,
                        argv=_stage_argv(stage.tool),
                        artifact_bytes=artifact_bytes,
                    )
                    tool_span["attributes"]["rex.job.exit_code"] = outcome.result.exit_code
                    row = self._sign_evidence(project_id, sha256, outcome, trace_id, parent_id)
                    rows.append(row)
                    # Checkpoint before the next stage can fail (#268): what is signed
                    # is already durable.
                    await self._checkpoint(row)
        return rows

    # --- one sandbox job -------------------------------------------------------------------------------

    async def _run_job(
        self, project_id: UUID, sha256: str, *, job_id: str, tool: str, argv: list[str], artifact_bytes: bytes
    ) -> JobOutcome:
        """Stage the input, issue the permit, run one sandbox job through the real runtime."""
        now = int(time.time())
        token = issue_permit(
            self._signing_key,
            job_id=job_id,
            project_id=project_id,
            artifact_sha256=sha256,
            aud="analysis",
            lifetime_seconds=PERMIT_LIFETIME_SECONDS,
            now=now,
        )
        claims = verify_permit(token, self._verifier_keys, now=now, allow_dev=self._allow_dev)

        input_dir = self._work_root / job_id / "input"
        output_dir = self._work_root / job_id / "output"
        input_dir.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)
        (input_dir / "sample.bin").write_bytes(artifact_bytes)
        if self.rules:
            (input_dir / "rules.yar").write_bytes(self.rules)

        job = WorkerJob(
            job_id=job_id,
            kind="analysis",
            project_id=project_id,
            artifact_sha256=sha256,
            permit_token=token,
            argv=argv,
            tool=ToolVersion(name=tool, version="pinned"),
            input_dir=input_dir,
            output_dir=output_dir,
        )
        result = await self._runtime.run_job(job)
        if result is None:
            raise RuntimeError(f"job {job_id} was refused by the runtime (permit or kind check)")
        return JobOutcome(result=result, permit_jti=claims.jti)

    # --- evidence --------------------------------------------------------------------------------------

    def _sign_evidence(
        self, project_id: UUID, sha256: str, outcome: JobOutcome, trace_id: int | None, parent_id: int | None
    ) -> EvidenceRow:
        """Sign one tool result into evidence (rule 8: the signed record is the proof)."""
        with span("rex.evidence", self._otel, trace_id=trace_id, parent_id=parent_id, service="rex-evidence"):
            raw = json.dumps(
                {
                    "tool": {"name": outcome.result.tool.name, "version": outcome.result.tool.version},
                    "raw_hash": outcome.result.raw_hash,
                },
                sort_keys=True,
            ).encode()
            record = self._signer.sign(
                project_id=project_id,
                permit_jti=outcome.permit_jti,
                artifact_sha256=sha256,
                tool_name=outcome.result.tool.name,
                result=raw,
            )
            return EvidenceRow.from_record(record)

    def persist_evidence(self, rows: list[EvidenceRow], database_url: str = "") -> None:
        """Write evidence rows into api.evidence (append-only table, migration 0004).

        Each project's rows are written in their own transaction with
        ``rex.project_id`` set first (issue #264): under FORCE RLS a least-privilege
        role's INSERT is refused without the scope, and with it the write stays inside
        the project the evidence belongs to. The same transaction appends the
        permit-issuance audit records (#270), so evidence and its audit trail commit
        or roll back together.
        """
        if not database_url:
            database_url = self._evidence_dsn
        if not database_url or not rows:
            return

        async def write() -> None:
            connection = await asyncpg.connect(database_url)
            try:
                for project_id, project_rows in group_evidence_rows(rows).items():
                    async with connection.transaction():
                        # The row-level-security scope for THIS project's writes (#264).
                        await connection.execute(
                            "SELECT set_config('rex.project_id', $1, true)",
                            project_id,
                        )
                        for row in project_rows:
                            await connection.execute(
                                """
                                INSERT INTO api.evidence
                                    (evidence_id, project_id, permit_jti, artifact_sha256, tool_name,
                                     result_hash, signed_at, signature, signer_kid)
                                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                                """,
                                row.evidence_id,
                                row.project_id,
                                row.permit_jti,
                                row.artifact_sha256,
                                row.tool_name,
                                row.result_hash,
                                row.signed_at,
                                row.signature,
                                row.signer_kid,
                            )
                            # The permit that produced this evidence is consumed here:
                            # one jti, one evidence row, one audit record (issue #263/#270).
                            await connection.execute(
                                """
                                INSERT INTO api.audit_log
                                    (actor, action, project_id, result, detail)
                                VALUES ($1, 'permit.issue', $2::uuid, 'success', $3::jsonb)
                                """,
                                "rex-analysis",
                                row.project_id,
                                json.dumps({"permit_jti": row.permit_jti, "tool": row.tool_name}),
                            )
            finally:
                await connection.close()

        asyncio.run(write())


def group_evidence_rows(rows: list[EvidenceRow]) -> dict[str, list[EvidenceRow]]:
    """Group evidence rows by project (insertion order preserved within a project).

    Each group is one RLS scope (#264): the writer sets ``rex.project_id`` per group,
    so a slice that somehow spans projects writes every project inside its own scope.
    """
    grouped: dict[str, list[EvidenceRow]] = {}
    for row in rows:
        grouped.setdefault(row.project_id, []).append(row)
    return grouped


def _stage_argv(tool: str) -> list[str]:
    """The sandbox argv for one pipeline stage (the input mount is /rex/input, rule 5).

    Every mapping lives in ``SANDBOX_ARGV`` — the registry ``validate_pipelines``
    checks pipelines against at load time (issue #268).
    """
    argv = SANDBOX_ARGV.get(tool)
    if argv is None:
        raise ValueError(f"no sandbox argv for tool {tool!r}")
    return list(argv)


__all__ = [
    "ARTIFACT_STORED_EVENT",
    "EVIDENCE_RECORDED_EVENT",
    "EvidenceRow",
    "JobOutcome",
    "SANDBOX_ARGV",
    "SkeletonRunner",
    "group_evidence_rows",
    "validate_pipelines",
]
