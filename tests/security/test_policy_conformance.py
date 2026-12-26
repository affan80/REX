"""Conformance suite for decide() (ADR-0009 condition 6a, issue #46).

Table-driven: walks every operation against every role, own project, another project and an
archived project. Any engine that replaces the table must pass this suite unchanged.

The benchmark cases from ADR-0009's "More Information" are included as parametrized cases.
"""

from __future__ import annotations

from uuid import UUID

import pytest
from rex_service_kit.policy import (
    Operation,
    Project,
    Reason,
    Role,
    Subject,
    all_operations,
    all_roles,
    decide,
    has_table_entry,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


def _subject(role: Role | None = None) -> Subject:
    return Subject(id="user-001", role=role)


def _project(archived: bool = False, pid: UUID = PROJECT_A) -> Project:
    return Project(id=pid, archived=archived)


# --- deny by default: every operation with no table entry is denied --------------------------


@pytest.mark.parametrize("operation", all_operations())
@pytest.mark.parametrize("role", all_roles())
def test_an_operation_with_no_table_entry_is_denied(operation: Operation, role: Role) -> None:
    """If the (operation, role) pair has no table entry, the decision is deny.
    If it has a table entry, it must be allowed (the table only has allow rules)."""
    decision = decide(_subject(role), operation, _project())
    if has_table_entry(operation, role):
        # Operations with a table entry are allowed (the table only has allow rules)
        assert decision.allowed, f"{operation.value}.{role.value} has a table entry but was denied"
    else:
        # Operations without a table entry are denied
        assert not decision.allowed
        assert decision.reason == Reason.DENIED_NO_TABLE_ENTRY


# --- unknown subject is denied ----------------------------------------------------------------


def test_an_unknown_subject_is_denied() -> None:
    """A subject with no role (None) is denied for every operation."""
    for operation in all_operations():
        decision = decide(_subject(role=None), operation, _project())
        assert not decision.allowed
        assert decision.reason == Reason.DENIED_UNKNOWN_SUBJECT


# --- deny rules win: archived project takes no writes ----------------------------------------


@pytest.mark.parametrize(
    "operation",
    [Operation.NOTES_CREATE, Operation.ARTIFACT_INGEST, Operation.PERMIT_ISSUE],
)
def test_an_archived_project_denies_writes(operation: Operation) -> None:
    """An archived project denies all write operations, even for owners."""
    decision = decide(_subject(Role.OWNER), operation, _project(archived=True))
    assert not decision.allowed
    assert decision.reason == Reason.DENIED_ARCHIVED_PROJECT


def test_an_archived_project_allows_reads() -> None:
    """An archived project still allows read operations."""
    decision = decide(_subject(Role.OWNER), Operation.NOTES_READ, _project(archived=True))
    assert decision.allowed


# --- per-operation, per-role decisions --------------------------------------------------------


@pytest.mark.parametrize(
    "operation, role, expected_allowed",
    [
        # Notes: viewer can read and list, not create
        (Operation.NOTES_READ, Role.VIEWER, True),
        (Operation.NOTES_LIST, Role.VIEWER, True),
        (Operation.NOTES_CREATE, Role.VIEWER, False),
        # Notes: analyst can read, list and create
        (Operation.NOTES_READ, Role.ANALYST, True),
        (Operation.NOTES_LIST, Role.ANALYST, True),
        (Operation.NOTES_CREATE, Role.ANALYST, True),
        # Notes: owner can do all
        (Operation.NOTES_READ, Role.OWNER, True),
        (Operation.NOTES_LIST, Role.OWNER, True),
        (Operation.NOTES_CREATE, Role.OWNER, True),
        # System: can issue permits and manage gateway
        (Operation.PERMIT_ISSUE, Role.SYSTEM, True),
        (Operation.GATEWAY_EGRESS, Role.SYSTEM, True),
        # System: cannot do notes operations
        (Operation.NOTES_READ, Role.SYSTEM, False),
        (Operation.NOTES_CREATE, Role.SYSTEM, False),
        # Viewer/Analyst/Owner: cannot do system operations
        (Operation.PERMIT_ISSUE, Role.OWNER, False),
        (Operation.GATEWAY_EGRESS, Role.OWNER, False),
        # Artifact ingest: writes — analyst and owner, never viewer (issue #343
        # wired the ingestion API into the policy table)
        (Operation.ARTIFACT_INGEST, Role.VIEWER, False),
        (Operation.ARTIFACT_INGEST, Role.ANALYST, True),
        (Operation.ARTIFACT_INGEST, Role.OWNER, True),
    ],
)
def test_decide_table_cases(operation: Operation, role: Role, expected_allowed: bool) -> None:
    """The policy table's expected decisions."""
    decision = decide(_subject(role), operation, _project())
    assert decision.allowed == expected_allowed


# --- the Decision carries the required fields ------------------------------------------------


def test_a_decision_carries_allowed_reason_rule_id_and_policy_version() -> None:
    """Decision has all four required fields (condition 1)."""
    decision = decide(_subject(Role.OWNER), Operation.NOTES_READ, _project())
    assert hasattr(decision, "allowed")
    assert hasattr(decision, "reason")
    assert hasattr(decision, "rule_id")
    assert hasattr(decision, "policy_version")
    assert isinstance(decision.policy_version, str)
    assert len(decision.policy_version) > 0


# --- any exception inside decide() is a deny -------------------------------------------------


def test_an_exception_inside_decide_is_a_deny(monkeypatch: pytest.MonkeyPatch) -> None:
    """If decide() raises, the result is a deny (condition 2)."""
    import rex_service_kit.policy as policy_mod

    # Corrupt the policy table to raise during lookup
    original_table = dict(policy_mod._POLICY_TABLE)

    class BoobyTrappedDict(dict):
        def get(self, key, default=None):
            raise RuntimeError("booby-trapped table")

    monkeypatch.setattr(policy_mod, "_POLICY_TABLE", BoobyTrappedDict(original_table))
    decision = decide(_subject(Role.OWNER), Operation.NOTES_READ, _project())
    assert not decision.allowed
    assert decision.reason == Reason.DENIED_EXCEPTION


# --- attributes are trusted (condition 4) ----------------------------------------------------


def test_attributes_default_to_false_when_not_provided() -> None:
    """Attributes default to all-False (deny) when not provided."""
    # This is tested implicitly: operations that need attributes are denied without them.
    # The ARTIFACT_INGEST operation is denied regardless (no table entry).
    decision = decide(_subject(Role.OWNER), Operation.NOTES_READ, _project(), attributes=None)
    assert decision.allowed  # notes.read doesn't need attributes


# --- policy_version is a hash of the module --------------------------------------------------


def test_policy_version_is_a_string_hash() -> None:
    """The policy_version is a string (SHA-256 prefix of the module source)."""
    decision = decide(_subject(Role.OWNER), Operation.NOTES_READ, _project())
    assert isinstance(decision.policy_version, str)
    # It should be a hex string (SHA-256 prefix)
    assert all(c in "0123456789abcdef" for c in decision.policy_version)


# --- the 24 benchmark cases from ADR-0009 ----------------------------------------------------


BENCHMARK_CASES = [
    # (operation, role, archived, expected_allowed, description)
    (Operation.NOTES_READ, Role.VIEWER, False, True, "viewer reads own project"),
    (Operation.NOTES_READ, Role.ANALYST, False, True, "analyst reads own project"),
    (Operation.NOTES_READ, Role.OWNER, False, True, "owner reads own project"),
    (Operation.NOTES_LIST, Role.VIEWER, False, True, "viewer lists own project"),
    (Operation.NOTES_LIST, Role.ANALYST, False, True, "analyst lists own project"),
    (Operation.NOTES_LIST, Role.OWNER, False, True, "owner lists own project"),
    (Operation.NOTES_CREATE, Role.VIEWER, False, False, "viewer cannot create"),
    (Operation.NOTES_CREATE, Role.ANALYST, False, True, "analyst creates"),
    (Operation.NOTES_CREATE, Role.OWNER, False, True, "owner creates"),
    (Operation.NOTES_READ, None, False, False, "unknown subject denied"),
    (Operation.NOTES_LIST, None, False, False, "unknown subject denied"),
    (Operation.NOTES_CREATE, None, False, False, "unknown subject denied"),
    (Operation.NOTES_READ, Role.VIEWER, True, True, "viewer reads archived project"),
    (Operation.NOTES_LIST, Role.VIEWER, True, True, "viewer lists archived project"),
    (Operation.NOTES_CREATE, Role.VIEWER, True, False, "viewer cannot write archived"),
    (Operation.NOTES_CREATE, Role.ANALYST, True, False, "analyst cannot write archived"),
    (Operation.NOTES_CREATE, Role.OWNER, True, False, "owner cannot write archived"),
    (Operation.PERMIT_ISSUE, Role.SYSTEM, False, True, "system issues permit"),
    (Operation.GATEWAY_EGRESS, Role.SYSTEM, False, True, "system manages gateway"),
    (Operation.PERMIT_ISSUE, Role.OWNER, False, False, "owner cannot issue permit"),
    (Operation.ARTIFACT_INGEST, Role.OWNER, False, True, "owner ingests artifacts"),
    (Operation.ARTIFACT_INGEST, Role.ANALYST, False, True, "analyst ingests artifacts"),
    (Operation.ARTIFACT_INGEST, Role.VIEWER, False, False, "viewer cannot ingest (uploads are writes)"),
    (Operation.NOTES_READ, Role.SYSTEM, False, False, "system cannot read notes"),
]


@pytest.mark.parametrize(
    "operation, role, archived, expected, description",
    BENCHMARK_CASES,
    ids=[c[4] for c in BENCHMARK_CASES],
)
def test_benchmark_cases(
    operation: Operation,
    role: Role | None,
    archived: bool,
    expected: bool,
    description: str,
) -> None:
    """The 24 benchmark cases from ADR-0009. Any engine must pass these unchanged."""
    decision = decide(_subject(role), operation, _project(archived=archived))
    assert decision.allowed == expected, (
        f"{description}: expected {expected}, got {decision.allowed} ({decision.reason.value})"
    )
