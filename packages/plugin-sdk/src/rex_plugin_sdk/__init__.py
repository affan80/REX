"""REX plugin SDK (issue #90).

Third-party tool adapters run inside REX workers as plugins, behind the #60
ToolAdapter contract. The SDK gives plugin authors the versioned contract and
gives workers the gate that decides whether a plugin may run:

- **Versioned plugin contract**: ``PLUGIN_CONTRACT_VERSION`` pins the API a
  plugin targets; a worker refuses a plugin built against a version it does
  not support.
- **Licence declared per plugin** (rule 14): the manifest's licence must be a
  canonical SPDX id allowed by the dependency licence policy (the same
  allowlist as ``.github/dependency-review-config.yml``, issue #38).
  LGPL/AGPL/SSPL/BUSL/GPL families are rejected with the rest of the policy.
- **Plugins run only in workers with permits** (rule 2, issue #55): a run
  needs verified ``PermitClaims`` bound to the artifact being analysed and to
  the worker kind the permit was issued for. No permit, forged token or
  mismatched scope: no run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

PLUGIN_CONTRACT_VERSION = "1.0.0"

#: Licences a third-party plugin may declare. Mirrors the owner-approved
#: allowlist in ``.github/dependency-review-config.yml`` (issue #38); a plugin
#: is a declared dependency of the worker image, so the same policy applies.
ALLOWED_PLUGIN_LICENSES: frozenset[str] = frozenset(
    {
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "ISC",
        "MIT",
        "MIT-0",
        "MPL-2.0",
        "PSF-2.0",
        "Unlicense",
        "Zlib",
        "0BSD",
    }
)

_PLUGIN_ID_RE = re.compile(r"^[a-z][a-z0-9-]*$")


class PluginError(Exception):
    """A plugin manifest or run request violates the plugin contract."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class PluginManifest:
    """What a plugin declares about itself (versioned plugin contract)."""

    plugin_id: str  # slug: lowercase letters, digits, hyphens
    display_name: str
    version: str  # the plugin's own semver
    api_version: str  # the PLUGIN_CONTRACT_VERSION the plugin targets
    license: str  # canonical SPDX id, allowed by the licence policy
    entrypoint: str  # "module:attr" the worker loads


@dataclass(frozen=True)
class PluginRunRequest:
    """A worker's request to run one plugin against one artifact."""

    plugin_id: str
    artifact_sha256: str
    claims: Any | None = None  # verified PermitClaims (rex_service_kit.permits)
    token: str | None = None  # raw token; only useful with verifier keys


def validate_manifest(
    manifest: PluginManifest,
    *,
    supported_api_versions: tuple[str, ...] = (PLUGIN_CONTRACT_VERSION,),
) -> None:
    """Validate a plugin manifest against the versioned contract.

    Raises:
        PluginError: ID-FORMAT, API-VERSION or LIC-DISALLOWED.
    """
    if not _PLUGIN_ID_RE.match(manifest.plugin_id):
        raise PluginError("ID-FORMAT", f"plugin_id {manifest.plugin_id!r} must be a lowercase slug")
    if manifest.api_version not in supported_api_versions:
        raise PluginError(
            "API-VERSION",
            f"plugin targets api_version {manifest.api_version!r}; worker supports {list(supported_api_versions)}",
        )
    if manifest.license not in ALLOWED_PLUGIN_LICENSES:
        raise PluginError(
            "LIC-DISALLOWED",
            f"licence {manifest.license!r} is not declared or not allowed by the policy (rule 14)",
        )


def authorize_plugin_run(
    manifest: PluginManifest,
    request: PluginRunRequest,
    *,
    worker_kind: str,
) -> Any:
    """Decide whether a worker may run a plugin against an artifact.

    The worker must present verified ``PermitClaims`` (issue #55) whose
    artifact hash matches the request and whose ``aud`` matches the worker
    kind running the plugin. Returns the verified claims for the job record.

    Raises:
        PluginError: PERMIT-REQUIRED, PROJECT-SCOPE or PERMIT-AUD.
    """
    claims = request.claims
    if claims is None:
        raise PluginError("PERMIT-REQUIRED", "plugins run only in workers with a verified permit (rule 2)")
    if claims.artifact_sha256 != request.artifact_sha256:
        raise PluginError("PROJECT-SCOPE", "permit is bound to a different artifact")
    if claims.aud != worker_kind:
        raise PluginError("PERMIT-AUD", f"permit aud {claims.aud!r} does not match worker kind {worker_kind!r}")
    return claims
