"""Backup policy for REX (issue #98), implementing the accepted ADRs.

- ADR-0021: encrypted restic repository on the second disk attached to PC 1;
  an off-site copy is the documented second layer.
- ADR-0022 (strict set): evidence RPO 15 min / RTO 4 h; PostgreSQL RPO 15 min
  / RTO 4 h; artifacts RPO 24 h / RTO 8 h; AI/memory RPO 24 h / RTO 24 h;
  cluster state RPO 1 week / RTO 8 h.

The schedule lives in version control (this module + the runbook README) so
a review changes it like any other code (ADR-0022: "the schedule lives in
version control, reviewed like code").
"""

from __future__ import annotations

from dataclasses import dataclass

DESTINATION = "restic repository on the second encrypted disk attached to PC 1"


@dataclass(frozen=True)
class BackupTarget:
    """One backup target with its strict-set RPO/RTO and its method."""

    name: str  # evidence, postgres, artifacts, memory, cluster
    rpo_minutes: int  # acceptable data loss (ADR-0022, strict set)
    rto_minutes: int  # acceptable restore time (ADR-0022, strict set)
    method: str  # how the data is captured
    encrypted: bool = True  # restic encrypts everything (rule 11, ADR-0021)


BACKUP_TARGETS: tuple[BackupTarget, ...] = (
    BackupTarget(
        name="evidence", rpo_minutes=15, rto_minutes=4 * 60, method="restic snapshot (append-only repo) + WAL"
    ),
    BackupTarget(
        name="postgres", rpo_minutes=15, rto_minutes=4 * 60, method="continuous WAL archiving + nightly restic snapshot"
    ),
    BackupTarget(name="artifacts", rpo_minutes=24 * 60, rto_minutes=8 * 60, method="nightly restic snapshot"),
    BackupTarget(name="memory", rpo_minutes=24 * 60, rto_minutes=24 * 60, method="nightly restic snapshot"),
    BackupTarget(
        name="cluster",
        rpo_minutes=7 * 24 * 60,
        rto_minutes=8 * 60,
        method="weekly restic snapshot (state is rebuildable from git + data backups)",
    ),
)


def schedule() -> dict[str, dict[str, str]]:
    """The backup schedule: cadence and destination per target.

    Cadences: ``continuous-wal`` (PostgreSQL WAL archiving, feeds the 15-min
    RPO), ``nightly-restic`` (restic snapshot once per day), ``weekly-restic``.
    The restic repository is the single encrypted destination (ADR-0021);
    the optional off-site copy is a documented second layer, not a separate
    policy object.
    """
    return {
        "evidence": {"cadence": "continuous-wal", "destination": DESTINATION},
        "postgres": {"cadence": "continuous-wal", "destination": DESTINATION},
        "artifacts": {"cadence": "nightly-restic", "destination": DESTINATION},
        "memory": {"cadence": "nightly-restic", "destination": DESTINATION},
        "cluster": {"cadence": "weekly-restic", "destination": DESTINATION},
    }
