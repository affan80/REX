"""PC 3 security gateway decision engine (issue #56, hard rule 7).

PC 3 is the lab's only egress path. This module is the gateway's enforcement
kernel: an in-memory decision function the PC 3 host runs before the first
packet leaves. It enforces destinations, protocols and budgets from the
**control-plane policy** — the rules are pinned at construction and never
read from the request (rule 7: never trust worker-supplied values). A forged
policy assertion on the request is accepted into the shape and ignored.

Every decision — allow or deny — is logged, append-only, reviewable later
(the production logger wires into the append-only audit log, #58; the log
here keeps the same shape so the kernel is testable without a database).

Default deny: with no matching rule, everything is refused.
"""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any
from uuid import UUID, uuid4

PROTOCOLS: frozenset[str] = frozenset({"tcp", "udp", "icmp"})

ALLOWED = "ALLOWED"
DEFAULT_DENY = "DEFAULT-DENY"
PROTOCOL_UNKNOWN = "PROTOCOL-UNKNOWN"
BUDGET_EXCEEDED = "BUDGET-EXCEEDED"


class RuleError(Exception):
    """The control-plane policy itself is malformed."""


@dataclass(frozen=True)
class EgressRule:
    """One control-plane egress rule: destination, protocol, ports, budget."""

    rule_id: str
    destination: str  # an IP, a CIDR network, or an exact hostname
    protocol: str  # tcp, udp or icmp
    ports: tuple[int, ...]  # empty for icmp
    budget_bytes: int  # total egress bytes this rule allows (control-plane)
    purpose: str

    def __post_init__(self) -> None:
        if self.protocol not in PROTOCOLS:
            raise RuleError(f"unknown protocol {self.protocol!r} in rule {self.rule_id!r}")
        if self.budget_bytes < 0:
            raise RuleError(f"rule {self.rule_id!r} has a negative budget")
        if any(port < 0 or port > 65535 for port in self.ports):
            raise RuleError(f"rule {self.rule_id!r} has a port outside 0-65535")

    def matches(self, destination: str, protocol: str, port: int | None) -> bool:
        """True if the rule covers this destination/protocol/port triple."""
        if protocol != self.protocol:
            return False
        if not self._destination_matches(destination):
            return False
        if self.protocol == "icmp":
            return True
        return port is not None and port in self.ports

    def _destination_matches(self, destination: str) -> bool:
        try:
            address = ipaddress.ip_address(destination)
        except ValueError:
            return destination == self.destination  # exact hostname match
        try:
            network = ipaddress.ip_network(self.destination, strict=False)
        except ValueError:
            return False  # rule is a hostname; a request IP never matches it
        if network.version != address.version:
            return False
        return address in network


@dataclass(frozen=True)
class EgressRequest:
    """One egress decision request.

    ``worker_policy`` is whatever the worker asserted about the egress (a
    forged header, a claimed allow-list, a bigger budget). The engine never
    reads it: it exists in the shape so a forged value is visible in the
    audit detail instead of silently dropped.
    """

    destination: str
    protocol: str
    port: int | None
    payload_bytes: int
    worker_policy: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class GatewayDecision:
    """One gateway decision: allowed or denied, with the reason and rule."""

    decision_id: UUID
    allowed: bool
    reason: str
    rule_id: str | None
    timestamp: int
    permit_jti: UUID | None
    project_id: UUID
    worker_policy: Mapping[str, Any] | None


@dataclass
class SecurityGateway:
    """The PC 3 egress decision engine (issue #56, rule 7).

    Rules are the control-plane policy, pinned at construction. Budgets are
    tracked per rule across requests. Every decision is appended to the
    decision log; the log is exposed append-only.
    """

    rules: tuple[EgressRule, ...]
    _budget_used: dict[str, int] = field(default_factory=dict, repr=False, compare=False)
    _decisions: list[GatewayDecision] = field(default_factory=list, repr=False, compare=False)

    def __post_init__(self) -> None:
        for rule in self.rules:
            if not isinstance(rule, EgressRule):
                raise RuleError("rules must be EgressRule instances")
        seen: set[str] = set()
        for rule in self.rules:
            if rule.rule_id in seen:
                raise RuleError(f"duplicate rule id {rule.rule_id!r}")
            seen.add(rule.rule_id)

    @property
    def decisions(self) -> tuple[GatewayDecision, ...]:
        """The append-only decision log (allow AND deny)."""
        return tuple(self._decisions)

    def decide(
        self,
        request: EgressRequest,
        *,
        project_id: UUID,
        permit_jti: UUID | None = None,
    ) -> GatewayDecision:
        """Decide one egress request against the control-plane policy.

        Every decision is logged before it is returned (an unaudited
        decision is a bug, not an optimization).
        """
        decision = self._evaluate(request, project_id=project_id, permit_jti=permit_jti)
        self._decisions.append(decision)
        return decision

    def _evaluate(
        self,
        request: EgressRequest,
        *,
        project_id: UUID,
        permit_jti: UUID | None,
    ) -> GatewayDecision:
        now = int(time.time())
        forged = MappingProxyType(request.worker_policy) if request.worker_policy else None

        if request.protocol not in PROTOCOLS:
            return self._decision(False, PROTOCOL_UNKNOWN, None, now, project_id, permit_jti, forged)

        matched: EgressRule | None = None
        for rule in self.rules:
            if rule.matches(request.destination, request.protocol, request.port):
                matched = rule
                break
        if matched is None:
            return self._decision(False, DEFAULT_DENY, None, now, project_id, permit_jti, forged)

        used = self._budget_used.get(matched.rule_id, 0)
        if used + request.payload_bytes > matched.budget_bytes:
            return self._decision(False, BUDGET_EXCEEDED, matched.rule_id, now, project_id, permit_jti, forged)

        self._budget_used[matched.rule_id] = used + request.payload_bytes
        return self._decision(True, ALLOWED, matched.rule_id, now, project_id, permit_jti, forged)

    def _decision(
        self,
        allowed: bool,
        reason: str,
        rule_id: str | None,
        now: int,
        project_id: UUID,
        permit_jti: UUID | None,
        forged: Mapping[str, Any] | None,
    ) -> GatewayDecision:
        return GatewayDecision(
            decision_id=uuid4(),
            allowed=allowed,
            reason=reason,
            rule_id=rule_id,
            timestamp=now,
            permit_jti=permit_jti,
            project_id=project_id,
            worker_policy=forged,
        )
