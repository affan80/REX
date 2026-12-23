"""Regression tests for the integration service (issue #92).

Outbound integrations (ticketing, webhooks) from the analysis platform. Rules covered:
- Outbound traffic goes through the PC 3 gateway only (#56, rule 7): the
  dispatcher asks the gateway for every send and refuses denied egress.
- Per-project config (rule 10): a dispatch may only use the config that
  belongs to the permit's project.
- Secrets live in the vault by reference (ADR-0015): configs carry a
  ``secret_ref``, never a secret value, and no secret reaches the payload.
"""

from __future__ import annotations

from uuid import UUID

import pytest
from rex_integration_service.config import EnvVault, IntegrationConfig, Vault
from rex_integration_service.dispatcher import DispatchError, DispatchResult, dispatch
from rex_service_kit.gateway import EgressRule, SecurityGateway

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


class RecordingSender:
    """A fake outbound transport: records what the dispatcher would send."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes]] = []

    def send(self, endpoint: str, payload: bytes) -> None:
        self.sent.append((endpoint, payload))


def webhook_config(project: UUID = PROJECT_A) -> IntegrationConfig:
    return IntegrationConfig(
        project_id=project,
        kind="webhook",
        endpoint="https://hooks.example.test/rex",
        secret_ref="REX_WEBHOOK_SECRET",
    )


def gateway_allowing() -> SecurityGateway:
    return SecurityGateway(
        (
            EgressRule(
                rule_id="hooks",
                destination="hooks.example.test",
                protocol="tcp",
                ports=(443,),
                budget_bytes=10**6,
                purpose="webhooks",
            ),
        )
    )


def claims_for(project: UUID = PROJECT_A):
    from rex_service_kit.permits import generate_signing_key, issue_permit, public_key_to_verifier_key, verify_permit

    key = generate_signing_key()
    token = issue_permit(
        key,
        job_id="job-92",
        project_id=project,
        artifact_sha256="ab" * 32,
        aud="analysis",
    )
    return verify_permit(token, [public_key_to_verifier_key(key)], allow_dev=True)


# --- outbound only via the PC 3 gateway -------------------------------------


def test_denied_egress_is_refused_and_never_sent() -> None:
    gateway = SecurityGateway(())  # default deny
    sender = RecordingSender()
    with pytest.raises(DispatchError) as exc:
        dispatch(webhook_config(), claims_for(), b"payload", gateway=gateway, sender=sender)
    assert exc.value.code == "DISPATCH-DENIED"
    assert sender.sent == []


def test_allowed_egress_sends_exactly_once() -> None:
    sender = RecordingSender()
    result = dispatch(webhook_config(), claims_for(), b"payload", gateway=gateway_allowing(), sender=sender)
    assert isinstance(result, DispatchResult)
    assert len(sender.sent) == 1
    assert sender.sent[0][1] == b"payload"
    assert result.decision.allowed is True


def test_dispatch_records_the_gateway_decision() -> None:
    gateway = gateway_allowing()
    result = dispatch(webhook_config(), claims_for(), b"p", gateway=gateway, sender=RecordingSender())
    assert result.decision_id == gateway.decisions[-1].decision_id


# --- per-project config (rule 10) --------------------------------------------


def test_config_from_another_project_is_refused() -> None:
    other_project_config = webhook_config(project=PROJECT_B)
    with pytest.raises(DispatchError) as exc:
        dispatch(
            other_project_config,
            claims_for(project=PROJECT_A),
            b"p",
            gateway=gateway_allowing(),
            sender=RecordingSender(),
        )
    assert exc.value.code == "PROJECT-SCOPE"


# --- secrets stay in the vault -----------------------------------------------


def test_config_carries_a_reference_not_a_secret() -> None:
    config = webhook_config()
    assert config.secret_ref == "REX_WEBHOOK_SECRET"
    assert "secret" not in config.__dict__  # no value field


def test_secret_is_resolved_from_the_vault_and_never_in_the_payload() -> None:
    vault: Vault = EnvVault({"REX_WEBHOOK_SECRET": "super-secret-value"})
    assert vault.resolve("REX_WEBHOOK_SECRET") == "super-secret-value"
    sender = RecordingSender()
    result = dispatch(
        webhook_config(), claims_for(), b"payload", gateway=gateway_allowing(), sender=sender, vault=vault
    )
    assert b"super-secret-value" not in sender.sent[0][1]
    assert result.secret_ref == "REX_WEBHOOK_SECRET"


def test_unknown_secret_ref_is_refused() -> None:
    vault: Vault = EnvVault({})
    with pytest.raises(DispatchError) as exc:
        dispatch(
            webhook_config(), claims_for(), b"p", gateway=gateway_allowing(), sender=RecordingSender(), vault=vault
        )
    assert exc.value.code == "SECRET-MISSING"


# --- kinds -------------------------------------------------------------------


def test_unknown_kind_is_refused() -> None:
    from rex_integration_service.config import ConfigError

    with pytest.raises(ConfigError):
        IntegrationConfig(project_id=PROJECT_A, kind="carrier-pigeon", endpoint="https://x.test", secret_ref="R")
