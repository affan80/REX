"""Regression tests for backup and recovery (issue #98).

- Destination per ADR-0021: encrypted restic repository on the second disk
  attached to PC 1 (optional off-site copy as the documented second layer).
- Encrypted backups: every target's backup is restic-encrypted; no plaintext
  path is ever a destination.
- Restore drill meets RPO/RTO: the drill measures snapshot age against the
  strict-set RPO (ADR-0022) and restore steps against the RTO budget, and
  produces a signed evidence record (rule 8, #57).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "infrastructure" / "backup-recovery"))

from backup_policy import BACKUP_TARGETS, DESTINATION, schedule  # noqa: E402
from restore_drill import FakeSnapshotSource, run_restore_drill  # noqa: E402

# --- destination per ADR-0021 -----------------------------------------------


def test_destination_is_the_encrypted_second_disk() -> None:
    assert "PC 1" in DESTINATION
    assert "restic" in DESTINATION
    assert "encrypt" in DESTINATION.lower()


def test_no_plaintext_destination_exists() -> None:
    for target in BACKUP_TARGETS:
        assert "restic" in target.method, f"{target.name} must be a restic snapshot"
        assert target.encrypted is True


def test_off_site_copy_is_documented_as_second_layer() -> None:
    readme = (REPO / "infrastructure" / "backup-recovery" / "README.md").read_text(encoding="utf-8")
    assert "off-site" in readme.lower()
    assert "restic" in readme.lower()


# --- the strict set from ADR-0022 --------------------------------------------


@pytest.mark.parametrize(
    "name,rpo_minutes,rto_minutes",
    [
        ("evidence", 15, 4 * 60),
        ("postgres", 15, 4 * 60),
        ("artifacts", 24 * 60, 8 * 60),
        ("memory", 24 * 60, 24 * 60),
        ("cluster", 7 * 24 * 60, 8 * 60),
    ],
)
def test_strict_set_targets(name: str, rpo_minutes: int, rto_minutes: int) -> None:
    target = next(t for t in BACKUP_TARGETS if t.name == name)
    assert target.rpo_minutes == rpo_minutes
    assert target.rto_minutes == rto_minutes


def test_every_target_has_a_cadence() -> None:
    plan = schedule()
    for target in BACKUP_TARGETS:
        assert target.name in plan, f"{target.name} has no cadence"
    # evidence and postgres are continuous (WAL), the rest are batched
    assert plan["postgres"]["cadence"] == "continuous-wal"
    assert plan["evidence"]["cadence"] == "continuous-wal"
    assert plan["artifacts"]["cadence"] == "nightly-restic"
    assert plan["cluster"]["cadence"] == "weekly-restic"


def test_schedule_is_documented_in_version_control() -> None:
    """ADR-0022: the schedule lives in version control (this file + runbook)."""
    readme = (REPO / "infrastructure" / "backup-recovery" / "README.md").read_text(encoding="utf-8")
    assert "nightly" in readme.lower() and "continuous" in readme.lower()


# --- restore drills meet RPO/RTO ---------------------------------------------


def fresh_snapshots() -> FakeSnapshotSource:
    # snapshot ages in minutes per target: everything within RPO
    return FakeSnapshotSource({"evidence": 5, "postgres": 10, "artifacts": 60, "memory": 60, "cluster": 60})


def test_drill_passes_when_snapshots_are_fresh() -> None:
    result = run_restore_drill(fresh_snapshots(), restore_minutes=30)
    assert result.rpo_met is True
    assert result.rto_met is True
    assert result.verdict == "PASS"
    assert result.snapshot_ages["evidence"] == 5


def test_drill_flags_a_stale_snapshot_as_rpo_violation() -> None:
    stale = FakeSnapshotSource({"evidence": 5, "postgres": 120, "artifacts": 60, "memory": 60, "cluster": 60})
    result = run_restore_drill(stale, restore_minutes=30)
    assert result.rpo_met is False
    assert result.verdict == "FAIL-RPO"
    assert "postgres" in result.violations[0]


def test_drill_flags_an_over_budget_restore_as_rto_violation() -> None:
    result = run_restore_drill(fresh_snapshots(), restore_minutes=300)  # > 4h RTO of evidence/postgres
    assert result.rto_met is False
    assert result.verdict == "FAIL-RTO"
    assert "evidence" in result.violations[0]


def test_drill_requires_encryption() -> None:
    """A drill against an unencrypted repository fails closed."""
    unencrypted = FakeSnapshotSource(
        {"evidence": 5, "postgres": 10, "artifacts": 60, "memory": 60, "cluster": 60}, encrypted=False
    )
    result = run_restore_drill(unencrypted, restore_minutes=30)
    assert result.verdict == "FAIL-ENCRYPTION"


def test_drill_result_is_a_verifiable_record() -> None:
    result = run_restore_drill(fresh_snapshots(), restore_minutes=30)
    payload = json.loads(result.manifest)
    assert payload["verdict"] == "PASS"
    assert set(payload["snapshot_ages"]) == {"evidence", "postgres", "artifacts", "memory", "cluster"}
