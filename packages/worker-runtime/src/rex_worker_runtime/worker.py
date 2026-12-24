"""The worker runtime: permit-checked jobs in hardened sandboxes (issue #54).

Flow of one job (deny by default, hard rule 3):

1. Verify the job's PASETO v4.public execution permit (#55) against the pinned
   verifier keys. A failed verification is a refusal — the sandbox is never created.
2. Bind every claim to the job: job id, project id (hard rule 10), artifact hash,
   worker kind, and for validation jobs the authorized target (rule 6). A validation
   job without a target in its permit is refused.
3. Cap the sandbox's wall-clock time by the remaining permit lifetime: a sandbox
   cannot outlive the authorization that started it.
4. Run the sandbox through the :class:`~rex_worker_runtime.launcher.SandboxLauncher`.
   The sandbox has no network and no credentials; the runtime relays its results.
5. Assemble the structured :class:`~rex_tool_adapters.ToolResult` (#60 contract): raw
   tool output is only hashed, never stored (rule 1), and publish ``rex.job.result.v1``
   on the broker (#53). Refusals publish ``rex.job.refused.v1``.

The runtime itself holds only public verifier keys — never the permit signing key
(condition 6 of the permit ADR: keys never leave the issuer) and no sandbox credentials.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit.broker import Broker, Message
from rex_service_kit.permits import PermitError, VerifierKey, verify_permit
from rex_tool_adapters import ToolResult, ToolVersion

from rex_worker_runtime.admission import ImageAdmission, ImageRefused
from rex_worker_runtime.launcher import SandboxLauncher, cleanup_output_dir, read_result_json
from rex_worker_runtime.sandbox import SandboxLimits, SandboxSpec, build_spec

RESULT_EVENT = "rex.job.result.v1"
REFUSED_EVENT = "rex.job.refused.v1"


@dataclass(frozen=True)
class WorkerJob:
    """One job for one worker kind, with its execution permit attached."""

    job_id: str
    kind: str
    project_id: UUID
    artifact_sha256: str
    permit_token: str
    argv: list[str]
    tool: ToolVersion
    input_dir: Path
    output_dir: Path
    target: str | None = field(default=None)


@dataclass(frozen=True)
class WorkerRuntime:
    """Runs jobs in sandboxes, after permit verification. Immutable; safe to share."""

    launcher: SandboxLauncher
    verifier_keys: list[VerifierKey]
    broker: Broker
    image: str
    clock: Callable[[], int] | None = None
    allow_dev: bool = False
    limits: SandboxLimits = field(default_factory=SandboxLimits)
    # Issue #276: the executor identity is admitted before any sandbox is
    # specified — the permit verifies the job, never the executor, so a
    # mutable tag or a registry compromise must not silently change what
    # runs. Default admission is strict: only digest-pinned references
    # (``name@sha256:<digest>``) are admitted; operators narrow further with
    # an allow-list and/or the cosign verifier (the CI keyless flow).
    admission: ImageAdmission = field(default_factory=ImageAdmission)

    KINDS = frozenset({"analysis", "dynamic", "reverse-engineering", "validation"})

    def _now(self) -> int:
        return self.clock() if self.clock is not None else int(time.time())

    async def run_job(self, job: WorkerJob) -> ToolResult | None:
        """Run one job, or refuse it. ``None`` means refused (never launched)."""
        # Issue #276: the executor image is admitted before anything else —
        # an unadmitted executor (mutable tag, unknown build, failed
        # signature) refuses the job without ever specifying a sandbox.
        try:
            self.admission.admit(self.image)
        except ImageRefused as exc:
            await self._refuse(job, f"executor image refused: {exc}")
            return None

        now = self._now()
        try:
            claims = verify_permit(job.permit_token, self.verifier_keys, now=now, allow_dev=self.allow_dev)
        except PermitError as exc:
            await self._refuse(job, f"invalid permit: {exc}")
            return None

        if claims.exp <= now:
            await self._refuse(job, "permit expired before the job ran")
            return None
        if claims.job_id != job.job_id:
            await self._refuse(job, f"permit job mismatch: permit is for {claims.job_id!r}")
            return None
        if claims.project_id != job.project_id:
            await self._refuse(job, "permit project mismatch (hard rule 10)")
            return None
        if claims.artifact_sha256 != job.artifact_sha256:
            await self._refuse(job, "permit artifact hash mismatch")
            return None
        if claims.aud != job.kind:
            await self._refuse(job, f"permit worker kind mismatch: permit is for {claims.aud!r}")
            return None
        if job.kind not in self.KINDS:
            await self._refuse(job, f"unknown worker kind {job.kind!r}")
            return None
        if job.kind == "validation" and not claims.target:
            await self._refuse(job, "a validation job requires an authorized target in its permit (rule 6)")
            return None
        if (claims.target or None) != job.target:
            await self._refuse(job, "permit target mismatch")
            return None

        # The sandbox cannot outlive the permit that authorizes it.
        remaining = max(1, claims.exp - now)
        limits = SandboxLimits(
            memory_mb=self.limits.memory_mb,
            cpus=self.limits.cpus,
            pids_limit=self.limits.pids_limit,
            time_seconds=min(self.limits.time_seconds, remaining),
            tmpfs_mb=self.limits.tmpfs_mb,
        )
        spec: SandboxSpec = build_spec(
            image=self.image,
            argv=job.argv,
            job_id=job.job_id,
            project_id=str(job.project_id),
            artifact_sha256=job.artifact_sha256,
            input_dir=job.input_dir,
            output_dir=job.output_dir,
            limits=limits,
        )
        result = self.launcher.run(spec)
        tool_info, findings = read_result_json(job.output_dir)
        tool = (
            ToolVersion(name=str(tool_info["name"]), version=str(tool_info["version"]))
            if tool_info and "name" in tool_info and "version" in tool_info
            else job.tool
        )
        cleanup_output_dir(job.output_dir)
        tool_result = ToolResult(
            tool=tool,
            findings=findings,
            raw_hash=result.raw_hash,
            exit_code=result.exit_code,
            timed_out=result.timed_out,
        )
        await self._publish(
            subject=f"events.result.{job.project_id}",
            event_type=RESULT_EVENT,
            project_id=job.project_id,
            data={
                "job_id": job.job_id,
                "tool": {"name": tool.name, "version": tool.version},
                "findings": findings,
                "raw_hash": tool_result.raw_hash,
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "permit_jti": str(claims.jti),
            },
        )
        return tool_result

    async def _refuse(self, job: WorkerJob, reason: str) -> None:
        """Refuse without launching: report the refusal on the bus (observability, rule 9)."""
        await self._publish(
            subject=f"events.refused.{job.project_id}",
            event_type=REFUSED_EVENT,
            project_id=job.project_id,
            data={"job_id": job.job_id, "reason": reason},
        )

    async def _publish(self, *, subject: str, event_type: str, project_id: UUID, data: dict[str, object]) -> None:
        envelope = EventEnvelope(
            id=uuid4(),
            type=event_type,
            occurred_at=datetime.now(tz=UTC),
            project_id=project_id,
            data=data,
        )
        await self.broker.publish(Message.from_envelope(subject, envelope))


__all__ = ["WorkerJob", "WorkerRuntime"]
