"""Gateway-gated outbound dispatch (issue #92, rules 7 and 10).

Every outbound send asks the PC 3 security gateway (#56) first: the
gateway's decision — not the worker's, not the config's — allows or refuses
the egress, and the decision id is part of the dispatch record. A refused
dispatch sends nothing.

Secrets are resolved from the vault (ADR-0015) at dispatch time and used
only for the transport's auth; they never enter the payload, the config,
or this module's records.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from rex_service_kit.gateway import EgressRequest, GatewayDecision, SecurityGateway
from rex_service_kit.permits import PermitClaims

from rex_integration_service.config import KINDS, IntegrationConfig, Vault


class DispatchError(Exception):
    """A dispatch was refused before anything was sent."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


class Sender(Protocol):
    """The outbound transport (http client in production, fake in tests)."""

    def send(self, endpoint: str, payload: bytes) -> None: ...


@dataclass(frozen=True)
class DispatchResult:
    """One successful dispatch: what was sent and under which decision."""

    endpoint: str
    bytes_sent: int
    decision_id: UUID
    decision: GatewayDecision
    secret_ref: str  # the reference used; never the value


def _endpoint_destination(endpoint: str) -> tuple[str, int]:
    """Extract the gateway-visible host and port from an https endpoint."""
    rest = endpoint.removeprefix("https://")
    host_port = rest.split("/", 1)[0]
    host, _, port = host_port.partition(":")
    return host, int(port) if port else 443


def dispatch(
    config: IntegrationConfig,
    claims: PermitClaims,
    payload: bytes,
    *,
    gateway: SecurityGateway,
    sender: Sender,
    vault: Vault | None = None,
) -> DispatchResult:
    """Send one outbound integration payload through the PC 3 gateway.

    Raises:
        DispatchError: KIND-UNKNOWN, PROJECT-SCOPE, DISPATCH-DENIED or
            SECRET-MISSING — always before anything is sent.
    """
    if config.kind not in KINDS:
        raise DispatchError("KIND-UNKNOWN", f"integration kind {config.kind!r} is not offered")
    if claims.project_id != config.project_id:
        raise DispatchError("PROJECT-SCOPE", "the permit's project does not own this integration config")

    host, port = _endpoint_destination(config.endpoint)
    decision = gateway.decide(
        EgressRequest(destination=host, protocol="tcp", port=port, payload_bytes=len(payload)),
        project_id=UUID(str(claims.project_id)),
        permit_jti=claims.jti,
    )
    if not decision.allowed:
        raise DispatchError("DISPATCH-DENIED", f"the PC 3 gateway denied egress ({decision.reason})")

    if vault is not None:
        try:
            vault.resolve(config.secret_ref)
        except KeyError as exc:
            raise DispatchError("SECRET-MISSING", f"vault has no entry for {config.secret_ref!r}") from exc

    sender.send(config.endpoint, payload)
    return DispatchResult(
        endpoint=config.endpoint,
        bytes_sent=len(payload),
        decision_id=decision.decision_id,
        decision=decision,
        secret_ref=config.secret_ref,
    )
