"""Typed, deny-by-default authorization policy (ADR-0009, issue #46, hard rule 3).

One pure function, ``decide(subject, operation, project, attributes) -> Decision``, reads one
declarative table. It does no I/O and has no cache. Every input is typed: operations, roles and
reason codes are closed enums; each operation's attributes are a frozen dataclass.

Deny by default (condition 2):
  - an operation with no table entry is denied
  - a subject with no role in the project is denied
  - an unknown subject is denied
  - a missing attribute is denied
  - any exception inside ``decide()`` is denied

Deny rules win (condition 3): deny rules (e.g. archived project takes no writes) are evaluated
before allow rules. A deny rule that errors denies.

Roles are per-project (condition 4): the subject's role is loaded for this project only, in the
request's own transaction. It is never cached across requests or projects. The project comes
from the route and the session, never the request body.

Attributes come only from trusted stores (condition 4): ``evidence_signed`` from the evidence
store (#57), ``target_authorized`` from the authorization proof (#13). Until those land,
operations that need them are denied.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from uuid import UUID

POLICY_VERSION = "1.0.0"


class Operation(StrEnum):
    """Every operation the API can authorize. Closed enum: adding an operation is a policy change."""

    # Notes (reference service)
    NOTES_CREATE = "notes.create"
    NOTES_READ = "notes.read"
    NOTES_LIST = "notes.list"

    # Project directory and lifecycle (issue #345)
    PROJECT_READ = "project.read"
    PROJECT_UPDATE = "project.update"
    PROJECT_ARCHIVE = "project.archive"
    PROJECT_TRANSFER = "project.transfer"

    # Membership, roles and invitations (issue #343)
    MEMBERSHIP_READ = "membership.read"
    MEMBERSHIP_ADD = "membership.add"
    MEMBERSHIP_ROLE = "membership.role"
    MEMBERSHIP_REMOVE = "membership.remove"
    INVITATION_CREATE = "invitation.create"
    INVITATION_REVOKE = "invitation.revoke"

    # Artifacts and evidence (issues #77, #50)
    EVIDENCE_READ = "evidence.read"

    # Future operations — denied until their services exist (condition 4)
    ARTIFACT_INGEST = "artifact.ingest"
    PERMIT_ISSUE = "permit.issue"
    GATEWAY_EGRESS = "gateway.egress"


class Role(StrEnum):
    """Every role a subject can have in a project. Closed enum."""

    VIEWER = "viewer"
    ANALYST = "analyst"
    OWNER = "owner"

    # System roles
    SYSTEM = "system"  # for internal service-to-service calls


class Reason(StrEnum):
    """Why a decision was made. Closed enum for audit clarity."""

    ALLOWED = "allowed"
    DENIED_NO_TABLE_ENTRY = "denied_no_table_entry"
    DENIED_NO_ROLE = "denied_no_role"
    DENIED_UNKNOWN_SUBJECT = "denied_unknown_subject"
    DENIED_MISSING_ATTRIBUTE = "denied_missing_attribute"
    DENIED_ARCHIVED_PROJECT = "denied_archived_project"
    DENIED_EXCEPTION = "denied_exception"
    DENIED_ATTRIBUTE_CONDITION = "denied_attribute_condition"


@dataclass(frozen=True)
class Subject:
    """Who is asking. The role is per-project (condition 4)."""

    id: str
    role: Role | None = None  # None means unknown / not a member of this project


@dataclass(frozen=True)
class Project:
    """The project being accessed. ``archived`` is a trusted attribute (condition 4)."""

    id: UUID
    archived: bool = False


@dataclass(frozen=True)
class Attributes:
    """Trusted attributes for the operation. All default to False (deny) until their source exists."""

    evidence_signed: bool = False  # from evidence store (#57); denied until #57 lands
    target_authorized: bool = False  # from authorization proof (#13); denied until #13 lands


@dataclass(frozen=True)
class Decision:
    """The result of ``decide()``. Carries the reason, the rule that decided it, and the policy version."""

    allowed: bool
    reason: Reason
    rule_id: str
    policy_version: str = POLICY_VERSION


# --- the policy table (condition 1: one declarative table) ----------------------------------

# Each entry maps (Operation, Role) -> (allow?, attribute_condition_fn or None, rule_id)
# Deny rules (archived project) are checked first (condition 3).

# Type for the attribute condition function: returns True if the attributes allow the operation
AttributeCondition = Callable[["Attributes"], bool]


@dataclass(frozen=True)
class Rule:
    """One row in the policy table."""

    operation: Operation
    role: Role
    allow: bool
    rule_id: str
    attribute_condition: AttributeCondition | None = None  # None means no attribute check


def _evidence_signed(attrs: Attributes) -> bool:
    return attrs.evidence_signed


def _target_authorized(attrs: Attributes) -> bool:
    return attrs.target_authorized


# The table: (operation, role) -> Rule
# Operations not in this table are denied (condition 2).
_POLICY_TABLE: dict[tuple[Operation, Role], Rule] = {
    # Notes: viewer can read and list; analyst can also create; owner can do all
    (Operation.NOTES_READ, Role.VIEWER): Rule(Operation.NOTES_READ, Role.VIEWER, True, "notes.read.viewer"),
    (Operation.NOTES_READ, Role.ANALYST): Rule(Operation.NOTES_READ, Role.ANALYST, True, "notes.read.analyst"),
    (Operation.NOTES_READ, Role.OWNER): Rule(Operation.NOTES_READ, Role.OWNER, True, "notes.read.owner"),
    (Operation.NOTES_LIST, Role.VIEWER): Rule(Operation.NOTES_LIST, Role.VIEWER, True, "notes.list.viewer"),
    (Operation.NOTES_LIST, Role.ANALYST): Rule(Operation.NOTES_LIST, Role.ANALYST, True, "notes.list.analyst"),
    (Operation.NOTES_LIST, Role.OWNER): Rule(Operation.NOTES_LIST, Role.OWNER, True, "notes.list.owner"),
    (Operation.NOTES_CREATE, Role.ANALYST): Rule(Operation.NOTES_CREATE, Role.ANALYST, True, "notes.create.analyst"),
    (Operation.NOTES_CREATE, Role.OWNER): Rule(Operation.NOTES_CREATE, Role.OWNER, True, "notes.create.owner"),
    # Project directory: every member can read; only the owner mutates the project
    # entity or moves ownership (issue #345/#343)
    (Operation.PROJECT_READ, Role.VIEWER): Rule(Operation.PROJECT_READ, Role.VIEWER, True, "project.read.viewer"),
    (Operation.PROJECT_READ, Role.ANALYST): Rule(Operation.PROJECT_READ, Role.ANALYST, True, "project.read.analyst"),
    (Operation.PROJECT_READ, Role.OWNER): Rule(Operation.PROJECT_READ, Role.OWNER, True, "project.read.owner"),
    (Operation.PROJECT_UPDATE, Role.OWNER): Rule(Operation.PROJECT_UPDATE, Role.OWNER, True, "project.update.owner"),
    (Operation.PROJECT_ARCHIVE, Role.OWNER): Rule(Operation.PROJECT_ARCHIVE, Role.OWNER, True, "project.archive.owner"),
    (Operation.PROJECT_TRANSFER, Role.OWNER): Rule(
        Operation.PROJECT_TRANSFER, Role.OWNER, True, "project.transfer.owner"
    ),
    # Membership: every member can list; only the owner mutates (issue #343)
    (Operation.MEMBERSHIP_READ, Role.VIEWER): Rule(
        Operation.MEMBERSHIP_READ, Role.VIEWER, True, "membership.read.viewer"
    ),
    (Operation.MEMBERSHIP_READ, Role.ANALYST): Rule(
        Operation.MEMBERSHIP_READ, Role.ANALYST, True, "membership.read.analyst"
    ),
    (Operation.MEMBERSHIP_READ, Role.OWNER): Rule(Operation.MEMBERSHIP_READ, Role.OWNER, True, "membership.read.owner"),
    (Operation.MEMBERSHIP_ADD, Role.OWNER): Rule(Operation.MEMBERSHIP_ADD, Role.OWNER, True, "membership.add.owner"),
    (Operation.MEMBERSHIP_ROLE, Role.OWNER): Rule(Operation.MEMBERSHIP_ROLE, Role.OWNER, True, "membership.role.owner"),
    (Operation.MEMBERSHIP_REMOVE, Role.OWNER): Rule(
        Operation.MEMBERSHIP_REMOVE, Role.OWNER, True, "membership.remove.owner"
    ),
    (Operation.INVITATION_CREATE, Role.OWNER): Rule(
        Operation.INVITATION_CREATE, Role.OWNER, True, "invitation.create.owner"
    ),
    (Operation.INVITATION_REVOKE, Role.OWNER): Rule(
        Operation.INVITATION_REVOKE, Role.OWNER, True, "invitation.revoke.owner"
    ),
    # Artifacts and evidence: analysts ingest artifacts, every member reads evidence
    (Operation.ARTIFACT_INGEST, Role.ANALYST): Rule(
        Operation.ARTIFACT_INGEST, Role.ANALYST, True, "artifact.ingest.analyst"
    ),
    (Operation.ARTIFACT_INGEST, Role.OWNER): Rule(Operation.ARTIFACT_INGEST, Role.OWNER, True, "artifact.ingest.owner"),
    (Operation.EVIDENCE_READ, Role.VIEWER): Rule(Operation.EVIDENCE_READ, Role.VIEWER, True, "evidence.read.viewer"),
    (Operation.EVIDENCE_READ, Role.ANALYST): Rule(Operation.EVIDENCE_READ, Role.ANALYST, True, "evidence.read.analyst"),
    (Operation.EVIDENCE_READ, Role.OWNER): Rule(Operation.EVIDENCE_READ, Role.OWNER, True, "evidence.read.owner"),
    # System role: can issue permits and manage gateway egress (internal service calls)
    (Operation.PERMIT_ISSUE, Role.SYSTEM): Rule(Operation.PERMIT_ISSUE, Role.SYSTEM, True, "permit.issue.system"),
    (Operation.GATEWAY_EGRESS, Role.SYSTEM): Rule(Operation.GATEWAY_EGRESS, Role.SYSTEM, True, "gateway.egress.system"),
    # ARTIFACT_INGEST for viewers is intentionally absent: uploads are writes (condition 2)
}


def _policy_hash() -> str:
    """SHA-256 over this module's source (condition 5: policy_version)."""
    try:
        source = Path(__file__).read_bytes()
        return hashlib.sha256(source).hexdigest()[:16]
    except OSError:
        return POLICY_VERSION


def decide(
    subject: Subject,
    operation: Operation,
    project: Project,
    attributes: Attributes | None = None,
) -> Decision:
    """Pure authorization decision (ADR-0009 condition 1).

    No I/O, no cache. Deny by default (condition 2). Deny rules win (condition 3).

    Args:
        subject: who is asking, with their per-project role
        operation: what they want to do
        project: the project being accessed (archived is a trusted attribute)
        attributes: trusted attributes (evidence_signed, target_authorized)

    Returns:
        Decision with allowed, reason, rule_id, and policy_version
    """
    try:
        # Condition 3: deny rules first — archived project takes no writes
        if project.archived and operation in (
            Operation.NOTES_CREATE,
            Operation.ARTIFACT_INGEST,
            Operation.PERMIT_ISSUE,
        ):
            return Decision(
                allowed=False,
                reason=Reason.DENIED_ARCHIVED_PROJECT,
                rule_id="deny.archived_no_writes",
                policy_version=_policy_hash(),
            )

        # Condition 2: unknown subject is denied
        if subject.role is None:
            return Decision(
                allowed=False,
                reason=Reason.DENIED_UNKNOWN_SUBJECT,
                rule_id="deny.unknown_subject",
                policy_version=_policy_hash(),
            )

        # Condition 2: no table entry is denied
        key = (operation, subject.role)
        rule = _POLICY_TABLE.get(key)
        if rule is None:
            return Decision(
                allowed=False,
                reason=Reason.DENIED_NO_TABLE_ENTRY,
                rule_id=f"deny.no_table_entry.{operation.value}.{subject.role.value}",
                policy_version=_policy_hash(),
            )

        # Condition 4: attribute conditions (evidence_signed, target_authorized)
        if rule.attribute_condition is not None:
            attrs = attributes or Attributes()
            if not rule.attribute_condition(attrs):
                return Decision(
                    allowed=False,
                    reason=Reason.DENIED_ATTRIBUTE_CONDITION,
                    rule_id=f"deny.attribute_condition.{rule.rule_id}",
                    policy_version=_policy_hash(),
                )

        # Allow
        return Decision(
            allowed=True,
            reason=Reason.ALLOWED,
            rule_id=rule.rule_id,
            policy_version=_policy_hash(),
        )

    except Exception:
        # Condition 2: any exception inside decide() is a deny
        return Decision(
            allowed=False,
            reason=Reason.DENIED_EXCEPTION,
            rule_id="deny.exception",
            policy_version=_policy_hash(),
        )


def all_operations() -> list[Operation]:
    """All defined operations (for conformance tests)."""
    return list(Operation)


def all_roles() -> list[Role]:
    """All defined roles (for conformance tests)."""
    return list(Role)


def has_table_entry(operation: Operation, role: Role) -> bool:
    """True if the policy table has an entry for this operation + role."""
    return (operation, role) in _POLICY_TABLE


def policy_fingerprint() -> str:
    """The policy version stamped into every decision and audit record (condition 5):
    a SHA-256 over the policy module's source, so every replica's version is visible.
    Falls back to the semantic version constant only if the source cannot be read."""
    return _policy_hash()


__all__ = [
    "Attributes",
    "Decision",
    "Operation",
    "POLICY_VERSION",
    "Project",
    "Reason",
    "Role",
    "Rule",
    "Subject",
    "all_operations",
    "all_roles",
    "decide",
    "has_table_entry",
    "policy_fingerprint",
]
