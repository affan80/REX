"""Signed TargetScope objects: the external-target authorization proof
(issues #95, #13 — ADR-0019, hard rules 6/7/11).

Rule 6 forbids touching any external target without verified authorization,
and "verified" must mean a machine-checkable artifact, not a promise. Per
ADR-0019 the proof is a TargetScope: a PASETO v4.public token (the owner's
Ed25519 key — the same trust anchor as the execution permits, ADR-0010)
carrying the authorized hosts/CIDRs, protocols and ports, the validity
window, an egress budget, the authorizing human's identity and the hash of
the human-readable authorization document.

Trust flow:
  - the control plane (PC 1) *signs* the scope; the worker never writes one
    (rule 7: never trust worker-supplied values),
  - every permit that may touch an external target carries the scope token
    in its ``target`` claim,
  - the PC 3 gateway (rex_service_kit.gateway) verifies the signature and
    decides egress from the *signed* claims before the first packet leaves.
  - the evidence chain records the verified scope with every external job
    (key id, claims, verification result — ADR-0019's confirmation).

Verification semantics follow ADR-0010 exactly: Ed25519 only, footer ``kid``
must match the pinned verifier key, strict claim set (unknown claims fail),
the time window is enforced with the shared +/-60 second clock tolerance,
and the key-epoch kill switch applies (a scope signed by a revoked epoch is
refused).

No new crypto and no new dependency: ``pyseto`` (MIT), already in the
supply chain for permits.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any
from uuid import UUID, uuid4

import pyseto
from cryptography.hazmat.primitives import serialization
from pyseto import Key, PysetoError

from rex_service_kit.permits import CLOCK_TOLERANCE_SECONDS, VerifierKey

# The egress protocols a scope may authorize (the gateway's set, defined
# here so both modules share one source of truth).
PROTOCOLS: frozenset[str] = frozenset({"tcp", "udp", "icmp"})

# The exact set of claims a TargetScope may carry (strict mode, ADR-0010).
SCOPE_CLAIMS = frozenset(
    {
        "scope_jti",
        "project_id",
        "authorizer",
        "hosts",
        "protocols",
        "not_before",
        "not_after",
        "budget_bytes",
        "doc_hash",
        "key_epoch",
    }
)


class TargetScopeError(Exception):
    """A TargetScope token could not be issued or verified.

    The message always starts with a machine-readable code, and ``code``
    carries it separately for programmatic use (gateway denial reasons,
    evidence results):

    - ``SCOPE-INVALID`` — malformed, wrong signature, unknown claims
    - ``SCOPE-EXPIRED`` — the window's ``not_after`` has passed
    - ``SCOPE-NOT-YET-VALID`` — the window's ``not_before`` has not arrived
    - ``SCOPE-WRONG-PROJECT`` — the scope belongs to another project
    - ``SCOPE-WRONG-EPOCH`` — signed by a revoked (older) key epoch
    """

    def __init__(self, message: str, code: str = "SCOPE-INVALID") -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class TargetScopeClaims:
    """The authorized external-target scope (ADR-0019's claim set).

    ``hosts`` holds CIDR networks or exact hostnames. ``protocols`` maps
    each allowed protocol to its allowed ports (icmp has no ports — an
    empty tuple). Everything is decided from these signed values only.
    """

    scope_jti: UUID
    project_id: UUID
    authorizer: str  # the human who approved the engagement (rule 6)
    hosts: tuple[str, ...]
    protocols: Mapping[str, tuple[int, ...]]
    not_before: int  # window start, Unix seconds
    not_after: int  # window end, Unix seconds
    budget_bytes: int  # total egress bytes the scope allows
    doc_hash: str  # sha-256 hex of the human authorization document
    key_epoch: int  # the signing key's epoch (revocation semantics)

    def __post_init__(self) -> None:
        if self.budget_bytes < 0:
            raise TargetScopeError("budget must not be negative")
        if self.not_before > self.not_after:
            raise TargetScopeError("scope window is inverted")
        if not self.hosts:
            raise TargetScopeError("a scope without hosts authorizes nothing")
        for host in self.hosts:
            if not self._valid_host(host):
                raise TargetScopeError(f"invalid host {host!r} in scope")
        if not self.protocols:
            raise TargetScopeError("a scope without protocols authorizes nothing")
        for protocol, ports in self.protocols.items():
            if protocol not in PROTOCOLS:
                raise TargetScopeError(f"unknown protocol {protocol!r} in scope")
            if protocol == "icmp" and ports:
                raise TargetScopeError("icmp scope carries no ports")
            if protocol != "icmp" and not ports:
                raise TargetScopeError(f"protocol {protocol!r} needs at least one port")
            if any(port < 0 or port > 65535 for port in ports):
                raise TargetScopeError(f"protocol {protocol!r} has a port outside 0-65535")
        if len(self.doc_hash) != 64 or any(c not in "0123456789abcdef" for c in self.doc_hash):
            raise TargetScopeError("doc_hash must be 64 lowercase hex characters")
        # freeze the protocol map so a claims object stays immutable
        object.__setattr__(self, "protocols", MappingProxyType(dict(self.protocols)))

    @staticmethod
    def _valid_host(host: str) -> bool:
        try:
            ipaddress.ip_network(host, strict=False)
            return True
        except ValueError:
            return "/" not in host and len(host) > 0

    def covers(self, destination: str, protocol: str, port: int | None) -> bool:
        """True if the signed scope authorizes this destination/protocol/port."""
        ports = self.protocols.get(protocol)
        if ports is None:
            return False
        if protocol != "icmp":
            if port is None or port not in ports:
                return False
        try:
            address = ipaddress.ip_address(destination)
        except ValueError:
            return destination in self.hosts  # exact hostname match
        for host in self.hosts:
            try:
                network = ipaddress.ip_network(host, strict=False)
            except ValueError:
                continue  # scope host is a hostname; a request IP never matches it
            if network.version == address.version and address in network:
                return True
        return False

    def to_message(self) -> dict[str, Any]:
        """Serialise to the PASETO message dict (strict claim set)."""
        return {
            "scope_jti": str(self.scope_jti),
            "project_id": str(self.project_id),
            "authorizer": self.authorizer,
            "hosts": list(self.hosts),
            "protocols": {p: list(ports) for p, ports in self.protocols.items()},
            "not_before": self.not_before,
            "not_after": self.not_after,
            "budget_bytes": self.budget_bytes,
            "doc_hash": self.doc_hash,
            "key_epoch": self.key_epoch,
        }


def issue_target_scope(key_obj: Any, claims: TargetScopeClaims) -> str:
    """Sign a TargetScope as a PASETO v4.public token (ADR-0019).

    The signing key is the owner's Ed25519 key — the same one that signs
    execution permits; it never leaves PC 1 (rule 11). The footer carries
    the key id so verifiers can pin it.
    """
    pem_private = key_obj.sk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key = Key.new(version=4, purpose="public", key=pem_private)
    footer = json.dumps({"kid": key_obj.kid})
    token = pyseto.encode(
        key=key,
        payload=json.dumps(claims.to_message()),
        footer=footer,
        serializer=json,
    )
    return token.decode("utf-8") if isinstance(token, bytes) else token


def verify_target_scope(
    token: str,
    verifier_keys: list[VerifierKey],
    *,
    project_id: UUID,
    now: int | None = None,
) -> TargetScopeClaims:
    """Verify a TargetScope token and return its claims (ADR-0019).

    Semantics (ADR-0010's, extended to scopes):
      - signature must verify against one of the pinned keys, and the
        footer ``kid`` must match that key,
      - strict claim set: unknown claims fail,
      - the window is checked with the shared +/-60s clock tolerance,
      - the scope's project must match the requesting project,
      - ``key_epoch`` older than the pinned epoch is refused (kill switch).

    Raises:
        TargetScopeError: with a machine code (see the class docstring).
    """
    now = now if now is not None else int(time.time())
    try:
        decoded = None
        matched_key: VerifierKey | None = None
        for vk in verifier_keys:
            try:
                pem_public = vk.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                key = Key.new(version=4, purpose="public", key=pem_public)
                candidate = pyseto.decode(keys=[key], token=token, deserializer=json)
                footer = candidate.footer if isinstance(candidate.footer, dict) else {}
                if footer.get("kid") != vk.kid:
                    continue
                decoded = candidate
                matched_key = vk
                break
            except PysetoError:
                continue
        if decoded is None or matched_key is None:
            raise TargetScopeError("signature verification failed: no key matched")

        message = decoded.payload if isinstance(decoded.payload, dict) else json.loads(decoded.payload)
        unknown = set(message.keys()) - SCOPE_CLAIMS
        if unknown:
            raise TargetScopeError(f"unknown claims: {sorted(unknown)}")

        if UUID(message["project_id"]) != project_id:
            raise TargetScopeError("scope belongs to another project", code="SCOPE-WRONG-PROJECT")

        not_before = int(message["not_before"])
        not_after = int(message["not_after"])
        if now < not_before - CLOCK_TOLERANCE_SECONDS:
            raise TargetScopeError("scope window has not started", code="SCOPE-NOT-YET-VALID")
        if now > not_after + CLOCK_TOLERANCE_SECONDS:
            raise TargetScopeError("scope window has closed", code="SCOPE-EXPIRED")

        key_epoch = int(message["key_epoch"])
        # Issue #250: the claim must equal the epoch of the key whose signature verified.
        # A `>=` check let a stolen old-epoch key mint scopes claiming any newer epoch
        # during a rotation grace window.
        if key_epoch != matched_key.key_epoch:
            raise TargetScopeError(
                f"scope key_epoch {key_epoch} does not match the pinned key's epoch {matched_key.key_epoch}",
                code="SCOPE-WRONG-EPOCH",
            )

        return TargetScopeClaims(
            scope_jti=UUID(message["scope_jti"]),
            project_id=UUID(message["project_id"]),
            authorizer=str(message["authorizer"]),
            hosts=tuple(message["hosts"]),
            protocols={p: tuple(ports) for p, ports in message["protocols"].items()},
            not_before=not_before,
            not_after=not_after,
            budget_bytes=int(message["budget_bytes"]),
            doc_hash=str(message["doc_hash"]),
            key_epoch=key_epoch,
        )
    except TargetScopeError:
        raise
    except (KeyError, ValueError, TypeError) as exc:
        raise TargetScopeError(f"malformed scope: {exc}") from exc
    except PysetoError as exc:
        raise TargetScopeError(f"verification failed: {exc}") from exc


def new_scope_claims_for_project(project_id: UUID, *, authorizer: str, hosts: tuple[str, ...]) -> TargetScopeClaims:
    """A dev/test helper: a one-hour, one-protocol scope with a fresh jti.

    Production issues scopes through PC 1's operator flow; this helper keeps
    dev workers and the test suite honest without a real operator present.
    """
    now = int(time.time())
    return TargetScopeClaims(
        scope_jti=uuid4(),
        project_id=project_id,
        authorizer=authorizer,
        hosts=hosts,
        protocols={"tcp": (443,)},
        not_before=now,
        not_after=now + 3600,
        budget_bytes=10 * 1024 * 1024,
        doc_hash="0" * 64,
        key_epoch=1,
    )
