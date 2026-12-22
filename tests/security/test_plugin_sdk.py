"""Regression tests for the Plugin SDK (issue #90).

Plugins are third-party tool adapters (issue #60 contract). Rules covered:
- The plugin contract is versioned; a plugin targeting an unsupported API
  version is rejected (versioned plugin contract).
- A plugin's licence must be declared and allowed by the dependency licence
  policy (rule 14; single source of truth mirrors
  .github/dependency-review-config.yml).
- Plugins run only in workers holding a verified execution permit bound to
  the artifact and the worker kind (rule 2/condition 2, issue #55).
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from rex_plugin_sdk import (
    PLUGIN_CONTRACT_VERSION,
    PluginError,
    PluginManifest,
    PluginRunRequest,
    authorize_plugin_run,
    validate_manifest,
)
from rex_service_kit.permits import (
    generate_signing_key,
    issue_permit,
    public_key_to_verifier_key,
    verify_permit,
)

PROJECT_A = uuid4()
ARTIFACT = "ab" * 32


def make_manifest(**overrides: object) -> PluginManifest:
    values: dict = {
        "plugin_id": "sample-scanner",
        "display_name": "Sample Scanner",
        "version": "0.3.1",
        "api_version": PLUGIN_CONTRACT_VERSION,
        "license": "Apache-2.0",
        "entrypoint": "sample_scanner.plugin:Plugin",
    }
    values.update(overrides)
    return PluginManifest(**values)


def verified_claims(artifact: str = ARTIFACT, aud: str = "dynamic"):
    key = generate_signing_key()
    token = issue_permit(
        key,
        job_id="job-1",
        project_id=PROJECT_A,
        artifact_sha256=artifact,
        aud=aud,
    )
    return verify_permit(token, [public_key_to_verifier_key(key)])


# --- versioned plugin contract -------------------------------------------


def test_contract_version_is_semver() -> None:
    assert PLUGIN_CONTRACT_VERSION == "1.0.0"


def test_valid_manifest_passes() -> None:
    validate_manifest(make_manifest())


def test_unsupported_api_version_rejected() -> None:
    with pytest.raises(PluginError) as exc:
        validate_manifest(make_manifest(api_version="9.9.9"))
    assert exc.value.code == "API-VERSION"


def test_future_contract_incompatible_rejected() -> None:
    """A plugin built against a different major contract is rejected."""
    with pytest.raises(PluginError) as exc:
        validate_manifest(make_manifest(api_version="2.0.0"))
    assert exc.value.code == "API-VERSION"


# --- licence declared per plugin -----------------------------------------


@pytest.mark.parametrize("license_id", ["GPL-3.0-only", "LGPL-3.0-only", "AGPL-3.0-only", "SSPL-1.0", "BUSL-1.1", ""])
def test_disallowed_or_missing_licence_rejected(license_id: str) -> None:
    with pytest.raises(PluginError) as exc:
        validate_manifest(make_manifest(license=license_id))
    assert exc.value.code == "LIC-DISALLOWED"


@pytest.mark.parametrize(
    "license_id", ["Apache-2.0", "MIT", "BSD-3-Clause", "MPL-2.0", "ISC"]
)
def test_allowed_licences_accepted(license_id: str) -> None:
    validate_manifest(make_manifest(license=license_id))


def test_bad_plugin_id_rejected() -> None:
    with pytest.raises(PluginError) as exc:
        validate_manifest(make_manifest(plugin_id="Sample Scanner!"))
    assert exc.value.code == "ID-FORMAT"


# --- plugins run only in workers with permits -----------------------------


def test_run_without_permit_rejected() -> None:
    manifest = make_manifest()
    request = PluginRunRequest(plugin_id=manifest.plugin_id, artifact_sha256=ARTIFACT)
    with pytest.raises(PluginError) as exc:
        authorize_plugin_run(manifest, request, worker_kind="dynamic")
    assert exc.value.code == "PERMIT-REQUIRED"


def test_run_with_unverified_token_rejected() -> None:
    """A forged token string is not a permit: it must verify before use."""
    manifest = make_manifest()
    request = PluginRunRequest(
        plugin_id=manifest.plugin_id, artifact_sha256=ARTIFACT, token="forged-token"
    )
    with pytest.raises(PluginError) as exc:
        authorize_plugin_run(manifest, request, worker_kind="dynamic")
    assert exc.value.code == "PERMIT-REQUIRED"


def test_run_bound_to_wrong_artifact_rejected() -> None:
    manifest = make_manifest()
    claims = verified_claims(artifact="cd" * 32)
    request = PluginRunRequest(
        plugin_id=manifest.plugin_id, artifact_sha256=ARTIFACT, claims=claims
    )
    with pytest.raises(PluginError) as exc:
        authorize_plugin_run(manifest, request, worker_kind="dynamic")
    assert exc.value.code == "PROJECT-SCOPE"


def test_run_in_wrong_worker_kind_rejected() -> None:
    """The permit's aud binds it to one worker kind; reuse elsewhere fails."""
    manifest = make_manifest()
    claims = verified_claims(aud="analysis")
    request = PluginRunRequest(
        plugin_id=manifest.plugin_id, artifact_sha256=ARTIFACT, claims=claims
    )
    with pytest.raises(PluginError) as exc:
        authorize_plugin_run(manifest, request, worker_kind="dynamic")
    assert exc.value.code == "PERMIT-AUD"


def test_authorized_run_returns_claims() -> None:
    manifest = make_manifest()
    claims = verified_claims()
    request = PluginRunRequest(
        plugin_id=manifest.plugin_id, artifact_sha256=ARTIFACT, claims=claims
    )
    authorized = authorize_plugin_run(manifest, request, worker_kind="dynamic")
    assert authorized.artifact_sha256 == ARTIFACT
    assert authorized.aud == "dynamic"
