"""TargetScope parsing for the validation worker (issues #94, #95, ADR-0019).

The execution permit carries an authorized target in its ``target`` claim —
a signed TargetScope object the control plane put there (the worker never
writes it; rule 7: never trust worker-supplied scope).

Two kinds are accepted:

- ``offline-fixture`` (#94): a canned benign fixture that exercises the
  validation check without touching any network.
- ``external-target`` (#95): the check definition plus the signed TargetScope
  PASETO token. The worker does *not* authorize from the token itself — the
  PC 3 gateway verifies it before any packet leaves (rule 6). Without a
  wired gateway the runner refuses external targets (offline-first default).

Everything else is refused.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


class ScopeError(Exception):
    """The permit's target claim is missing, malformed or not allowed."""


@dataclass(frozen=True)
class OfflineTargetScope:
    """An authorized run against a canned offline fixture (no network)."""

    check: dict[str, Any]  # the check definition (name, fixture, expectation)


@dataclass(frozen=True)
class ExternalTargetScope:
    """An authorized run against an external target (#95, ADR-0019).

    ``check`` is the check definition the control plane authorized (including
    the exact destination/protocol/port). ``scope_token`` is the signed
    TargetScope PASETO; the PC 3 gateway verifies it — the worker treats it
    as opaque bytes and never parses authorization out of it.
    """

    check: dict[str, Any]
    scope_token: str


def parse_target_scope(target: str | None) -> OfflineTargetScope | ExternalTargetScope:
    """Parse the permit's ``target`` claim into a usable scope.

    Raises:
        ScopeError: TARGET-REQUIRED or SCOPE-MALFORMED (unknown kind, missing
            check definition, or an external scope without its signed token).
    """
    if not target:
        raise ScopeError("TARGET-REQUIRED: a validation job requires an authorized target in its permit (rule 6)")
    try:
        payload = json.loads(target)
        if not isinstance(payload, dict):
            raise ValueError("target is not an object")
    except ValueError as exc:
        raise ScopeError("SCOPE-MALFORMED: the permit target is not a TargetScope object") from exc
    kind = payload.get("kind")
    if kind == "offline-fixture":
        check = payload.get("check")
        if not isinstance(check, dict) or not check:
            raise ScopeError("SCOPE-MALFORMED: the offline scope carries no check definition")
        return OfflineTargetScope(check=check)
    if kind == "external-target":
        check = payload.get("check")
        scope_token = payload.get("scope_token")
        if not isinstance(check, dict) or not check:
            raise ScopeError("SCOPE-MALFORMED: the external scope carries no check definition")
        if not isinstance(scope_token, str) or not scope_token.startswith("v4.public."):
            raise ScopeError("SCOPE-MALFORMED: the external scope carries no signed TargetScope token")
        return ExternalTargetScope(check=check, scope_token=scope_token)
    raise ScopeError(f"SCOPE-MALFORMED: unknown target kind {kind!r}")
