"""The egress IP-pinning contract tests (#260).

`decide_external()` authorizes the destination *string* from the verified scope; the
transport must not re-resolve DNS at send time. `pin_destination` is the specified
contract: resolve once, re-match every resolved address against the verified claims,
pin the address for the connection, and hand back both the name and the IP for the
decision record. These tests pin the rebinding refusals and the honest path.
"""

from __future__ import annotations

from dataclasses import replace
from uuid import UUID

import pytest
from rex_service_kit.egress_pinning import PinnedDestination, pin_destination
from rex_service_kit.target_scope import TargetScopeError, new_scope_claims_for_project

PROJECT = UUID("00000000-0000-4000-8000-00000000000a")


def _scope(*hosts: str):
    return new_scope_claims_for_project(PROJECT, authorizer="assessor", hosts=hosts)


def test_a_literal_ip_is_pinned_directly() -> None:
    pinned = pin_destination("10.0.0.1", _scope("10.0.0.0/24"), protocol="tcp", port=443)
    assert pinned == PinnedDestination(destination="10.0.0.1", resolved_ip="10.0.0.1", resolved_all=("10.0.0.1",))


def test_a_literal_ip_outside_the_scope_is_refused() -> None:
    with pytest.raises(TargetScopeError, match="SCOPE-DNS-REBIND|not covered"):
        pin_destination("10.9.9.9", _scope("10.0.0.0/24"), protocol="tcp", port=443)


def test_a_name_resolving_inside_the_scope_is_pinned_to_the_ip() -> None:
    claims = _scope("10.0.0.0/24")
    pinned = pin_destination(
        "target.lab",
        claims,
        protocol="tcp",
        port=443,
        resolver=lambda name: ("10.0.0.7",) if name == "target.lab" else (),
    )
    assert pinned.resolved_ip == "10.0.0.7"
    assert pinned.destination == "target.lab"
    assert pinned.resolved_all == ("10.0.0.7",)


def test_a_name_resolving_outside_the_scope_is_refused_as_rebinding() -> None:
    """The scope authorizes a name; DNS answers with an attacker address -> refused."""
    claims = _scope("target.lab")
    with pytest.raises(TargetScopeError, match="SCOPE-DNS-REBIND|resolved outside"):
        pin_destination(
            "target.lab",
            claims,
            protocol="tcp",
            port=443,
            resolver=lambda name: ("203.0.113.99",),  # TEST-NET-3: outside anything authorized
        )


def test_a_mixed_answer_is_refused_even_when_one_address_is_in_scope() -> None:
    """Partial rebinding is rebinding: a rotating answer could slip one connection through."""
    claims = _scope("10.0.0.0/24")
    with pytest.raises(TargetScopeError, match="mix of in-scope and out-of-scope"):
        pin_destination(
            "target.lab",
            claims,
            protocol="tcp",
            port=443,
            resolver=lambda name: ("10.0.0.7", "203.0.113.99"),
        )


def test_an_unresolvable_name_is_refused_not_bypassed() -> None:
    def broken(name: str) -> tuple[str, ...]:
        raise OSError("dns down")

    with pytest.raises(TargetScopeError, match="SCOPE-UNRESOLVABLE"):
        pin_destination("target.lab", _scope("10.0.0.0/24"), protocol="tcp", port=443, resolver=broken)


def test_an_empty_answer_is_refused_not_bypassed() -> None:
    with pytest.raises(TargetScopeError, match="SCOPE-UNRESOLVABLE"):
        pin_destination("target.lab", _scope("10.0.0.0/24"), protocol="tcp", port=443, resolver=lambda name: ())


def test_the_pinned_ip_is_what_the_claims_cover_not_what_the_worker_sent() -> None:
    """The re-match runs against the RESOLVED address, never the requested string."""
    claims = _scope("10.0.0.0/24", "target.lab")  # the name is authorized...
    with pytest.raises(TargetScopeError, match="SCOPE-DNS-REBIND|resolved outside"):
        pin_destination(
            "target.lab",  # ...but the address it resolves to is not
            claims,
            protocol="tcp",
            port=443,
            resolver=lambda name: ("203.0.113.99",),
        )


def test_a_port_outside_the_claims_refuses_even_with_the_ip_in_scope() -> None:
    claims = replace(_scope("10.0.0.0/24"), protocols={"tcp": (8443,)})
    with pytest.raises(TargetScopeError, match="SCOPE-DNS-REBIND|not covered"):
        pin_destination("10.0.0.1", claims, protocol="tcp", port=443)
