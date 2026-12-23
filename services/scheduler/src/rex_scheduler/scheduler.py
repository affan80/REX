"""The scheduler core (issue #76): plans pipelines, issues permits, dispatches jobs.

The scheduler is control-plane: it holds the permit **signing** key (#55, condition 6 —
keys never leave the issuer) and turns an identification (#51) into permitted, project-
scoped job dispatches on the broker (#53). What it never does:

- put signing material into a dispatch — the token is all a worker gets (the sandbox gets
  even less: the #54 env allowlist);
- dispatch a dynamic-analysis stage unless the policy allows it (deny by default, rule 3);
- leave the project scope out of anything — the subject, the envelope and the permit all
  carry it (hard rule 10).

`plan` is a pure function of its inputs (time is passed in explicitly), so the walking
skeleton (#77) and tests can drive it deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from rex_contracts.events.event_envelope import EventEnvelope
from rex_service_kit.broker import Broker, Message
from rex_service_kit.permits import SigningKey, issue_permit

from rex_scheduler.pipelines import (
    ANY_FORMAT,
    PipelineDefinition,
    PipelineStage,
    pipeline_for,
)

DISPATCH_EVENT = "rex.job.dispatch.v1"
PERMIT_LIFETIME_SECONDS = 300  # condition 9: offline jobs get 5 minutes


@dataclass(frozen=True)
class Policy:
    """What the scheduler is allowed to dispatch. Deny by default (rule 3)."""

    allow_dynamic: bool = False
    allow_reverse_engineering: bool = False


@dataclass(frozen=True)
class JobDispatch:
    """One job the scheduler is about to publish, with its permit already attached."""

    job_id: str
    kind: str
    tool: str
    project_id: UUID
    artifact_sha256: str
    permit_token: str
    subject: str
    stage: PipelineStage
    pipeline: str


@dataclass(frozen=True)
class DispatchPlan:
    """The result of planning one identification: dispatches plus recorded skips."""

    dispatches: tuple[JobDispatch, ...]
    skipped: tuple[str, ...]  # (stage description, reason) pairs flattened for display

    @property
    def reasons(self) -> tuple[str, ...]:
        return tuple(s.split(":", 1)[1] for s in self.skipped if ":" in s)


class SchedulerPermits:
    """Issues execution permits for pipeline stages. Holds the signing key, shares nothing."""

    def __init__(self, key: SigningKey) -> None:
        self._key = key

    def issue(
        self,
        *,
        job_id: str,
        project_id: UUID,
        artifact_sha256: str,
        aud: str,
        target: str | None = None,
        now: int,
    ) -> str:
        return issue_permit(
            self._key,
            job_id=job_id,
            project_id=project_id,
            artifact_sha256=artifact_sha256,
            aud=aud,
            target=target,
            lifetime_seconds=PERMIT_LIFETIME_SECONDS,
            now=now,
        )


class Scheduler:
    """Plans pipelines and publishes permitted dispatches on the broker."""

    def __init__(
        self,
        broker: Broker,
        permits: SchedulerPermits,
        pipelines: tuple[PipelineDefinition, ...],
        *,
        policy: Policy | None = None,
        clock_now: int | None = None,
    ) -> None:
        self._broker = broker
        self._permits = permits
        self._pipelines = pipelines
        self._policy = policy if policy is not None else Policy()
        self._clock_now = clock_now

    def _now(self) -> int:
        if self._clock_now is not None:
            return self._clock_now
        return int(datetime.now(tz=UTC).timestamp())

    def plan(
        self,
        project_id: UUID,
        artifact_sha256: str,
        identified_format: str,
        *,
        target: str | None = None,
    ) -> DispatchPlan:
        """Pick the pipeline for an identified format and permit every stage.

        Pure: the same inputs give the same plan (the permit clock is injected).
        """
        pipeline = pipeline_for(self._pipelines, identified_format)
        now = self._now()
        dispatches: list[JobDispatch] = []
        skipped: list[str] = []
        for index, stage in enumerate(pipeline.stages):
            if stage.requires_format is not None and stage.requires_format != identified_format:
                skipped.append(
                    f"{pipeline.name}/{index}:{identified_format!r} does not satisfy {stage.requires_format!r}"
                )
                continue
            if stage.kind == "dynamic" and not self._policy.allow_dynamic:
                skipped.append(f"{pipeline.name}/{index}:dynamic analysis is not allowed by policy (rule 3)")
                continue
            if stage.kind == "reverse-engineering" and not self._policy.allow_reverse_engineering:
                skipped.append(f"{pipeline.name}/{index}:reverse-engineering is not allowed by policy (rule 3)")
                continue
            job_id = f"{pipeline.name}-{index}-{artifact_sha256[:12]}"
            token = self._permits.issue(
                job_id=job_id,
                project_id=project_id,
                artifact_sha256=artifact_sha256,
                aud=stage.kind,
                target=target if stage.kind == "validation" else None,
                now=now,
            )
            dispatches.append(
                JobDispatch(
                    job_id=job_id,
                    kind=stage.kind,
                    tool=stage.tool,
                    project_id=project_id,
                    artifact_sha256=artifact_sha256,
                    permit_token=token,
                    subject=f"jobs.{stage.kind}.{project_id}",
                    stage=stage,
                    pipeline=pipeline.name,
                )
            )
        return DispatchPlan(dispatches=tuple(dispatches), skipped=tuple(skipped))

    async def publish(self, plan: DispatchPlan, *, identified_format: str) -> int:
        """Publish every dispatch of a plan as `rex.job.dispatch.v1` on its job subject."""
        published = 0
        for dispatch in plan.dispatches:
            envelope = EventEnvelope(
                id=uuid4(),
                type=DISPATCH_EVENT,
                occurred_at=datetime.now(tz=UTC),
                project_id=dispatch.project_id,
                data={
                    "job_id": dispatch.job_id,
                    "kind": dispatch.kind,
                    "tool": dispatch.tool,
                    "artifact_sha256": dispatch.artifact_sha256,
                    "permit_token": dispatch.permit_token,
                    "pipeline": dispatch.pipeline,
                    "identified_format": identified_format,
                },
            )
            await self._broker.publish(Message.from_envelope(dispatch.subject, envelope))
            published += 1
        return published

    @staticmethod
    def fallback_format(definitions: tuple[PipelineDefinition, ...]) -> str:
        """Documentation helper: the fallback trigger is always `any`."""
        return ANY_FORMAT
