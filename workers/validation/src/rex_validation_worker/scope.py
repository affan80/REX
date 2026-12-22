"""TargetScope parsing for the validation worker (issues #94, #13/ADR-0019).

The execution permit carries an authorized target in its ``target`` claim —
a signed TargetScope object the control plane put there (the worker never
writes it; rule 7: never trust worker-supplied scope).

First iteration is **offline only**: the only accepted scope kind is
``offline-fixture`` — a canned benign fixture that exercises the validation
check without touching any network. External targets need the PC 3 gateway
(#56) plus the signed authorization flow (#95) and are refused here even if
a permit somehow carries one.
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


def parse_target_scope(target: str | None) -> OfflineTargetScope:
    """Parse the permit's ``target`` claim into a usable scope.

    Raises:
        ScopeError: TARGET-REQUIRED, SCOPE-MALFORMED or SCOPE-OFFLINE-ONLY.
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
    if kind == "external-target":
        raise ScopeError(
            "SCOPE-OFFLINE-ONLY: external targets are refused in the offline-first iteration "
            "(#95 wires the PC 3 gateway and the signed authorization flow)"
        )
    if kind != "offline-fixture":
        raise ScopeError(f"SCOPE-MALFORMED: unknown target kind {kind!r}")
    check = payload.get("check")
    if not isinstance(check, dict) or not check:
        raise ScopeError("SCOPE-MALFORMED: the offline scope carries no check definition")
    return OfflineTargetScope(check=check)
