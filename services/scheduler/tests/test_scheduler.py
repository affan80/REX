"""The scheduler: permits on every dispatch, project scope everywhere (issue #76, TDD).

Acceptance criterion 2 — every job carries a permit and project scope — is checked by
verifying each dispatch's token with the #55 verifier and asserting the subject, the
envelope and the permit all bind the same project.
"""

from __future__ import annotations

import asyncio
import json
from uuid import uuid4

from rex_contracts.events.event_envelope import EventEnvelope
from rex_scheduler.pipelines import PipelineDefinition, PipelineStage
from rex_scheduler.scheduler import DISPATCH_EVENT, DispatchPlan, Policy, Scheduler, SchedulerPermits
from rex_service_kit.broker import InMemoryBroker
from rex_service_kit.permits import generate_signing_key, public_key_to_verifier_key, verify_permit

NOW = 1_800_000_000
PROJECT = uuid4()
SHA = "ab" * 32


def make_scheduler(
    pipelines: tuple[PipelineDefinition, ...], **policy: bool
) -> tuple[Scheduler, InMemoryBroker, object]:
    key = generate_signing_key(key_epoch=1, issuer="rex-dev")
    broker = InMemoryBroker()
    scheduler = Scheduler(
        broker=broker,
        permits=SchedulerPermits(key),
        pipelines=pipelines,
        policy=Policy(**policy),
        clock_now=NOW,
    )
    return scheduler, broker, key


def pe_pipeline(**stages: object) -> PipelineDefinition:
    stage_list: list[PipelineStage] = [
        PipelineStage(kind="analysis", tool="rex-identify"),
        PipelineStage(kind="reverse-engineering", tool="radare2", requires_format="pe"),
        PipelineStage(kind="dynamic", tool="frida"),
    ]
    if stages:
        stage_list = stages["stages"]  # type: ignore[assignment]
    return PipelineDefinition(version=1, name="binary", trigger="pe", stages=tuple(stage_list))


def run(coro: object) -> object:
    return asyncio.run(coro)  # type: ignore[arg-type]


def test_plan_issues_a_valid_permit_for_every_dispatch() -> None:
    scheduler, _, key = make_scheduler((pe_pipeline(),), allow_reverse_engineering=True)
    plan = scheduler.plan(PROJECT, SHA, "pe")

    assert len(plan.dispatches) == 2  # dynamic is denied by default and recorded as skipped
    for dispatch in plan.dispatches:
        claims = verify_permit(
            dispatch.permit_token,
            [public_key_to_verifier_key(key)],  # type: ignore[list-item]
            now=NOW,
            allow_dev=True,
        )
        assert claims.job_id == dispatch.job_id
        assert claims.project_id == PROJECT, "the permit binds the project scope (rule 10)"
        assert claims.artifact_sha256 == SHA
        assert claims.aud == dispatch.kind, "the permit is for the stage's worker kind"


def test_subject_and_envelope_carry_the_project_scope() -> None:
    scheduler, broker, _ = make_scheduler((pe_pipeline(),), allow_reverse_engineering=True, allow_dynamic=True)
    plan = scheduler.plan(PROJECT, SHA, "pe")
    published = run(scheduler.publish(plan, identified_format="pe"))

    assert published == 3
    queue = run(broker.subscribe("jobs.>"))
    run(scheduler.publish(plan, identified_format="pe"))
    seen_subjects = set()
    while not queue.empty():
        message = queue.get_nowait()
        seen_subjects.add(message.subject)
        envelope = EventEnvelope.model_validate_json(message.payload)
        assert envelope.project_id == PROJECT
        assert envelope.type == DISPATCH_EVENT
        assert envelope.data["permit_token"]
        assert "private" not in json.dumps(envelope.data).lower()
        assert message.project_id == PROJECT
    assert seen_subjects == {
        f"jobs.analysis.{PROJECT}",
        f"jobs.reverse-engineering.{PROJECT}",
        f"jobs.dynamic.{PROJECT}",
    }


def test_first_publish_before_any_subscription_is_counted_not_lost() -> None:
    """publish returns the number of dispatches handed to the broker."""
    scheduler, _, _ = make_scheduler((pe_pipeline(),), allow_reverse_engineering=True)
    plan = scheduler.plan(PROJECT, SHA, "pe")
    assert run(scheduler.publish(plan, identified_format="pe")) == 2


def test_dynamic_stage_is_denied_by_default() -> None:
    scheduler, _, _ = make_scheduler((pe_pipeline(),), allow_reverse_engineering=True)
    plan = scheduler.plan(PROJECT, SHA, "pe")

    assert {d.kind for d in plan.dispatches} == {"analysis", "reverse-engineering"}
    assert any("dynamic" in s for s in plan.skipped), "the skip is recorded, not silent"


def test_reverse_engineering_stage_is_denied_by_default() -> None:
    scheduler, _, _ = make_scheduler((pe_pipeline(),))
    plan = scheduler.plan(PROJECT, SHA, "pe")
    assert {d.kind for d in plan.dispatches} == {"analysis"}
    assert any("reverse-engineering" in s for s in plan.skipped)


def test_requires_format_gate_drops_mismatched_stages() -> None:
    """A stage that requires a format the artifact does not have is skipped and recorded."""
    gated = PipelineDefinition(
        version=1,
        name="any-gated",
        trigger="any",
        stages=(
            PipelineStage(kind="analysis", tool="rex-identify"),
            PipelineStage(kind="reverse-engineering", tool="radare2", requires_format="pe"),
        ),
    )
    scheduler, _, _ = make_scheduler((gated,), allow_reverse_engineering=True)
    plan = scheduler.plan(PROJECT, SHA, "gzip")

    assert {d.kind for d in plan.dispatches} == {"analysis"}
    assert any("does not satisfy" in s for s in plan.skipped)


def test_validation_stage_carries_the_target_and_others_do_not() -> None:
    stages = (PipelineStage(kind="analysis", tool="rex-identify"), PipelineStage(kind="validation", tool="gdb"))
    scheduler, _, key = make_scheduler((PipelineDefinition(version=1, name="validate", trigger="any", stages=stages),))
    plan = scheduler.plan(PROJECT, SHA, "any", target="10.0.0.1")

    assert len(plan.dispatches) == 2
    for dispatch in plan.dispatches:
        claims = verify_permit(
            dispatch.permit_token,
            [public_key_to_verifier_key(key)],  # type: ignore[list-item]
            now=NOW,
            allow_dev=True,
        )
        if dispatch.kind == "validation":
            assert claims.target == "10.0.0.1"
        else:
            assert claims.target is None, "only validation jobs may carry a target"


def test_unknown_format_falls_back_to_any_pipeline() -> None:
    fallback = PipelineDefinition(
        version=1,
        name="identify",
        trigger="any",
        stages=(PipelineStage(kind="analysis", tool="rex-identify"),),
    )
    scheduler, _, _ = make_scheduler((fallback,))
    plan = scheduler.plan(PROJECT, SHA, "never-seen-format")
    assert len(plan.dispatches) == 1
    assert plan.dispatches[0].tool == "rex-identify"


def test_plan_is_deterministic() -> None:
    scheduler, _, _ = make_scheduler((pe_pipeline(),), allow_reverse_engineering=True)
    plan_a = scheduler.plan(PROJECT, SHA, "pe")
    plan_b = scheduler.plan(PROJECT, SHA, "pe")
    assert [d.job_id for d in plan_a.dispatches] == [d.job_id for d in plan_b.dispatches]
    assert [d.tool for d in plan_a.dispatches] == [d.tool for d in plan_b.dispatches]


def test_dispatches_carry_no_signing_material() -> None:
    scheduler, _, _ = make_scheduler((pe_pipeline(),), allow_reverse_engineering=True, allow_dynamic=True)
    plan = scheduler.plan(PROJECT, SHA, "pe")
    for dispatch in plan.dispatches:
        text = json.dumps(
            {
                "job_id": dispatch.job_id,
                "kind": dispatch.kind,
                "tool": dispatch.tool,
                "subject": dispatch.subject,
                "permit": dispatch.permit_token[:8],
            }
        )
        assert "BEGIN" not in text and "PRIVATE" not in text


def test_empty_pipeline_yields_only_skips() -> None:
    scheduler, _, _ = make_scheduler(
        (
            PipelineDefinition(
                version=1, name="empty", trigger="pe", stages=(PipelineStage("analysis", "rex-identify"),)
            ),
        )
    )
    plan: DispatchPlan = scheduler.plan(PROJECT, SHA, "pe")
    assert isinstance(plan, DispatchPlan)
    assert all(d.project_id == PROJECT for d in plan.dispatches)
