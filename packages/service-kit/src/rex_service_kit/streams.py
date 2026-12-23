"""Stream and consumer declarations as code (ADR-0008 condition 3, issue #53).

Streams, consumers and accounts are declared in the repository and applied by a PC 1
admin identity, never created by clients. One stream per job kind, with the project in
the subject (``jobs.<kind>.<project>``); durable pull consumers with explicit ack,
``MaxDeliver=1``, a bounded ``MaxAckPending`` and an ``AckWait`` longer than the job
kind's longest deadline.

This module is the single source of truth for stream and consumer configuration. The
NATS admin applies these declarations on startup; clients never create or modify them.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StreamDeclaration:
    """A JetStream stream declaration (condition 3)."""

    name: str
    subjects: list[str]
    max_msgs_per_subject: int  # per-project cap (condition 6); discard_new_per_subject
    retention: str = "limits"  # limits | interest | work_queue
    storage: str = "file"  # file | memory
    duplicate_window: str = "2m"  # Nats-Msg-Id deduplication window (condition 5)


@dataclass(frozen=True)
class ConsumerDeclaration:
    """A JetStream durable pull consumer declaration (condition 3)."""

    name: str
    stream: str
    durable_name: str
    max_deliver: int = 1  # at most once (condition 4); never redeliver
    max_ack_pending: int = 16  # bounded; per job kind
    ack_wait: str = "300s"  # longer than the job kind's longest deadline
    ack_policy: str = "explicit"  # workers must ack explicitly


# The job stream: one stream per job kind. Subjects are jobs.<kind>.<project>.
JOB_STREAMS: dict[str, StreamDeclaration] = {
    "analysis": StreamDeclaration(
        name="JOBS_ANALYSIS",
        subjects=["jobs.analysis.*"],
        max_msgs_per_subject=100,  # per-project cap: 100 analysis jobs queued
    ),
    "validation": StreamDeclaration(
        name="JOBS_VALIDATION",
        subjects=["jobs.validation.*"],
        max_msgs_per_subject=50,
    ),
    "reverse-engineering": StreamDeclaration(
        name="JOBS_REVERSE_ENGINEERING",
        subjects=["jobs.reverse-engineering.*"],
        max_msgs_per_subject=25,
    ),
    "dynamic": StreamDeclaration(
        name="JOBS_DYNAMIC",
        subjects=["jobs.dynamic.*"],
        max_msgs_per_subject=10,  # dynamic analysis is expensive; lower cap
    ),
}

# The event stream: events stay on PC 1 (condition 7). One stream for all events.
EVENT_STREAM = StreamDeclaration(
    name="EVENTS",
    subjects=["events.>"],
    max_msgs_per_subject=1000,  # events are smaller; higher cap
)

# Consumers: one durable pull consumer per job kind, per worker kind.
# MaxDeliver=1 (condition 4): a lost job is never redelivered; it becomes a new job.
JOB_CONSUMERS: dict[str, ConsumerDeclaration] = {
    "analysis": ConsumerDeclaration(
        name="analysis-worker",
        stream="JOBS_ANALYSIS",
        durable_name="analysis-worker",
        ack_wait="600s",  # analysis can take up to 10 minutes
    ),
    "validation": ConsumerDeclaration(
        name="validation-worker",
        stream="JOBS_VALIDATION",
        durable_name="validation-worker",
        ack_wait="300s",
    ),
    "reverse-engineering": ConsumerDeclaration(
        name="reverse-engineering-worker",
        stream="JOBS_REVERSE_ENGINEERING",
        durable_name="reverse-engineering-worker",
        ack_wait="900s",  # RE can take up to 15 minutes
    ),
    "dynamic": ConsumerDeclaration(
        name="dynamic-worker",
        stream="JOBS_DYNAMIC",
        durable_name="dynamic-worker",
        ack_wait="1800s",  # dynamic analysis can take up to 30 minutes
    ),
}


def all_streams() -> list[StreamDeclaration]:
    """All stream declarations: job streams + the event stream."""
    return [*JOB_STREAMS.values(), EVENT_STREAM]


def all_consumers() -> list[ConsumerDeclaration]:
    """All consumer declarations."""
    return list(JOB_CONSUMERS.values())


__all__ = [
    "ConsumerDeclaration",
    "EVENT_STREAM",
    "JOB_CONSUMERS",
    "JOB_STREAMS",
    "StreamDeclaration",
    "all_consumers",
    "all_streams",
]
