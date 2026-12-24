"""The egress IP-pinning contract (#260, finding F-17).

`decide_external()` judges the destination *string* from the verified scope. If the
future egress transport re-resolved DNS at send time, an attacker-controlled DNS
server could rebind between the decision and the connection — the decision record
says the scoped name, the bytes go elsewhere. The contract, specified now so it is
in place before the transport is built:

1. resolve once (the transport connects to exactly the returned IP),
2. re-match every resolved address against the *verified* claims,
3. pin the address for the connection (SNI/Host keep the authorized name),
4. log both the name and the resolved IP in the decision record.

A name whose DNS answers with any address outside the scope is refused
(``SCOPE-DNS-REBIND``): partial rebinding is still rebinding. An unresolvable name
is refused (``SCOPE-UNRESOLVABLE``). Literal IP destinations are pinned directly.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

from rex_service_kit.target_scope import TargetScopeClaims, TargetScopeError


@dataclass(frozen=True)
class PinnedDestination:
    """The result of resolution + re-matching: what the transport must connect to."""

    destination: str  # the authorized name or literal IP
    resolved_ip: str  # the pinned address — the socket connects here, and nowhere else
    resolved_all: tuple[str, ...]  # every address DNS returned, for the decision record


def _default_resolver(destination: str) -> tuple[str, ...]:
    answers = socket.getaddrinfo(destination, None)
    return tuple(sorted({str(answer[4][0]) for answer in answers}))


def pin_destination(
    destination: str,
    claims: TargetScopeClaims,
    *,
    protocol: str,
    port: int,
    resolver=None,
) -> PinnedDestination:
    """Resolve once, re-match against the verified claims, and pin the address (#260).

    Args:
        destination: the destination string the worker asked for (name or literal IP)
        claims: the *verified* TargetScope claims (from ``verify_target_scope``)
        protocol: the egress protocol of the request (tcp/udp/icmp)
        port: the destination port of the request
        resolver: injectable ``(destination) -> tuple[str, ...]`` for tests; the
            production transport passes its own resolver so the answer it got is the
            answer it uses.

    Raises:
        TargetScopeError: ``SCOPE-DNS-REBIND`` when a resolved address is outside the
            scope, ``SCOPE-UNRESOLVABLE`` when DNS fails.
    """
    try:
        literal = ipaddress.ip_address(destination)
    except ValueError:
        literal = None

    if literal is not None:
        if not claims.covers(destination, protocol, port):
            raise TargetScopeError(
                f"destination {destination} is not covered by the verified scope",
                code="SCOPE-DNS-REBIND",
            )
        return PinnedDestination(destination=destination, resolved_ip=destination, resolved_all=(destination,))

    resolve = resolver if resolver is not None else _default_resolver
    try:
        resolved = tuple(resolve(destination))
    except OSError as exc:
        raise TargetScopeError(f"destination {destination} does not resolve: {exc}", code="SCOPE-UNRESOLVABLE") from exc
    if not resolved:
        raise TargetScopeError(f"destination {destination} does not resolve", code="SCOPE-UNRESOLVABLE")

    covered = tuple(address for address in resolved if claims.covers(address, protocol, port))
    if not covered:
        raise TargetScopeError(
            f"destination {destination} resolved outside the verified scope "
            f"({', '.join(resolved)}) — refusing a possible DNS rebinding",
            code="SCOPE-DNS-REBIND",
        )

    # Partial rebinding is rebinding: EVERY address must be covered, not just the one
    # we would connect to, or a rotating DNS answer could slip one connection through.
    if len(covered) != len(resolved):
        raise TargetScopeError(
            f"destination {destination} resolved to a mix of in-scope and out-of-scope "
            f"addresses ({', '.join(resolved)}) — refusing a possible DNS rebinding",
            code="SCOPE-DNS-REBIND",
        )

    return PinnedDestination(destination=destination, resolved_ip=covered[0], resolved_all=resolved)


__all__ = ["PinnedDestination", "pin_destination"]
