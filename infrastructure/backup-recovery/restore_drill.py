"""Restore drills (issue #98): prove the backups meet their RPO/RTO.

A drill takes the current restic snapshot ages (from the repository, faked
in tests) and a measured restore time, then judges:

- **RPO**: every target's freshest snapshot must be inside its RPO window
  (ADR-0022 strict set). A stale snapshot fails the drill before anything
  is restored.
- **RTO**: the measured restore time must be inside every target's RTO.
- **Encryption**: the repository must be encrypted; an unencrypted
  repository fails closed (ADR-0021).

The result is a JSON manifest — a verifiable record for the evidence chain
(rule 8) that an operator can archive after each drill.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from backup_policy import BACKUP_TARGETS


class FakeSnapshotSource:
    """Test double: snapshot ages in minutes per target + repository encryption."""

    def __init__(self, ages_minutes: dict[str, int], *, encrypted: bool = True) -> None:
        self.ages_minutes = ages_minutes
        self.encrypted = encrypted


@dataclass(frozen=True)
class DrillResult:
    """One drill's outcome, with a manifest for the evidence chain."""

    verdict: str  # PASS, FAIL-RPO, FAIL-RTO, FAIL-ENCRYPTION
    rpo_met: bool
    rto_met: bool
    snapshot_ages: dict[str, int]
    violations: tuple[str, ...]
    manifest: str  # canonical JSON, hashable into evidence (#57)


def run_restore_drill(source: FakeSnapshotSource, *, restore_minutes: int) -> DrillResult:
    """Judge the current backup posture against ADR-0022's strict set."""
    violations: list[str] = []

    if not source.encrypted:
        payload = _manifest("FAIL-ENCRYPTION", False, False, {}, ("repository is not encrypted",))
        return DrillResult("FAIL-ENCRYPTION", False, False, {}, ("repository is not encrypted",), payload)

    ages = {t.name: source.ages_minutes.get(t.name, -1) for t in BACKUP_TARGETS}

    rpo_met = True
    for target in BACKUP_TARGETS:
        age = ages[target.name]
        if age < 0:
            violations.append(f"{target.name}: no restic snapshot exists")
            rpo_met = False
        elif age > target.rpo_minutes:
            violations.append(f"{target.name}: freshest snapshot is {age} min old; RPO is {target.rpo_minutes} min")
            rpo_met = False

    rto_met = True
    for target in BACKUP_TARGETS:
        if restore_minutes > target.rto_minutes:
            violations.append(
                f"{target.name}: measured restore {restore_minutes} min exceeds the RTO budget of {target.rto_minutes} min"
            )
            rto_met = False

    if not rpo_met:
        verdict = "FAIL-RPO"
    elif not rto_met:
        verdict = "FAIL-RTO"
    else:
        verdict = "PASS"
    manifest = _manifest(verdict, rpo_met, rto_met, ages, tuple(violations))
    return DrillResult(verdict, rpo_met, rto_met, ages, tuple(violations), manifest)


def _manifest(verdict: str, rpo_met: bool, rto_met: bool, ages: dict[str, int], violations: tuple[str, ...]) -> str:
    payload: dict[str, Any] = {
        "drill": "restore",
        "policy": "ADR-0022 strict set",
        "destination": "ADR-0021 restic on the second encrypted disk (PC 1)",
        "verdict": verdict,
        "rpo_met": rpo_met,
        "rto_met": rto_met,
        "snapshot_ages": ages,
        "violations": list(violations),
    }
    return json.dumps(payload, sort_keys=True)
