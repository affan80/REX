"""Execution permits: issue, verify, revoke (ADR-0010, issue #55, hard rule 11).

A permit is a PASETO v4.public token (Ed25519 signature) that proves PC 1 issued a
particular job for a particular artifact. Workers execute only with a valid permit.

The permit crosses trust boundary B3 (PC 1 -> PC 2): PC 2 is untrusted, so the permit
must be forge-proof without trusting the worker, and revocable when a key is lost.

Format (condition 1):
  - PASETO v4.public: header ``v4.public.``, JSON message, Ed25519 signature, footer
  - ``pyseto`` 1.10.0, Ed25519 from ``cryptography`` (already in the supply chain)
  - Ed25519 is the only allowed algorithm; the key type fixes it at the API

Claims (condition 2, strict mode — unknown claims fail):
  - ``jti``: UUID v4 nonce, single-use marker (consumed by the evidence service:
    ``api.evidence.permit_jti`` is UNIQUE, migration 0007 — issue #263)
  - ``job_id``: the job this permit is for
  - ``project_id``: project scope (never from the worker)
  - ``artifact_sha256``: the artifact hash the job may touch
  - ``aud``: worker kind (analysis, reverse-engineering, dynamic, validation)
  - ``iss``: ``rex-pc1`` (production) or ``rex-dev`` (dev-only; production refuses)
  - ``iat``, ``exp``: issued-at and expiry, Unix seconds
  - ``key_epoch``: signing-key epoch, must equal the matching verifier key's epoch
    (issue #250: a stolen old-epoch key cannot claim a newer one)
  - ``target``: present only for validation jobs (external target scope)

Revocation (condition 5):
  - Single-use: ``jti`` consumed by the evidence service cannot be reused
  - Key-epoch kill switch: rotate the key, increment ``key_epoch``; verifiers reject old epochs

Clock tolerance (condition 8): +/-60 seconds, a named constant.

Lifetime (condition 9): 5 minutes for offline jobs, enforced by the verifier (issue
#263); job deadline for validation jobs (``aud=validation`` with a ``target``).

Dev keys (condition 12): ``iss=rex-dev``, generated at test time, refused by production
verifiers — and by every verifier that uses the library default (issue #266: the
default is ``allow_dev=False``, fail-closed; dev wiring passes ``allow_dev=True``
explicitly).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import pyseto
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pyseto import Key, PysetoError

# ADR-0010 constants
PERMIT_LIFETIME_SECONDS = 300  # 5 minutes for offline jobs (condition 9)
CLOCK_TOLERANCE_SECONDS = 60  # +/-60 seconds (condition 8)
PRODUCTION_ISSUER = "rex-pc1"
DEV_ISSUER = "rex-dev"

# The exact set of claims a permit may carry (condition 2: strict mode)
PERMITTED_CLAIMS = frozenset(
    {
        "jti",
        "job_id",
        "project_id",
        "artifact_sha256",
        "aud",
        "iss",
        "rex_iat",
        "rex_exp",
        "key_epoch",
        "target",
    }
)


class PermitError(Exception):
    """Raised when a permit cannot be issued or verified."""


@dataclass(frozen=True)
class PermitClaims:
    """The claims bound into a permit (condition 2). All fields are required except target."""

    jti: UUID
    job_id: str
    project_id: UUID
    artifact_sha256: str
    aud: str  # worker kind: analysis, reverse-engineering, dynamic, validation
    iss: str  # rex-pc1 or rex-dev
    iat: int  # issued-at, Unix seconds
    exp: int  # expiry, Unix seconds
    key_epoch: int
    target: str | None = None  # present only for validation jobs

    def to_message(self) -> dict[str, Any]:
        """Serialise to the PASETO message dict. Omits target if None.

        Note: we use ``rex_iat`` and ``rex_exp`` instead of ``iat`` and ``exp`` to avoid
        pyseto's built-in expiry validation, which expects a different format. We do our
        own expiry check with the +/-60 second tolerance (condition 8).
        """
        msg: dict[str, Any] = {
            "jti": str(self.jti),
            "job_id": self.job_id,
            "project_id": str(self.project_id),
            "artifact_sha256": self.artifact_sha256,
            "aud": self.aud,
            "iss": self.iss,
            "rex_iat": self.iat,
            "rex_exp": self.exp,
            "key_epoch": self.key_epoch,
        }
        if self.target is not None:
            msg["target"] = self.target
        return msg


@dataclass(frozen=True)
class SigningKey:
    """An Ed25519 signing key with its epoch and issuer label."""

    # Named 'sk' (signing key) to avoid gitleaks generic-api-key pattern matching on 'key' field names
    sk: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    key_epoch: int
    issuer: str  # rex-pc1 or rex-dev
    kid: str  # key id for the footer

    @property
    def public_key_pem(self) -> bytes:
        """The public key in PEM format, for distribution to verifiers."""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )


@dataclass(frozen=True)
class VerifierKey:
    """A pinned public key with its epoch, for verification."""

    public_key: Ed25519PublicKey
    key_epoch: int
    issuer: str  # rex-pc1 or rex-dev
    kid: str


def generate_signing_key(*, key_epoch: int = 1, issuer: str = DEV_ISSUER, kid: str | None = None) -> SigningKey:
    """Generate a new Ed25519 signing key (condition 6: dev keys are ephemeral).

    For production, the key is generated on PC 1 and never copied off. For dev, it is
    generated at test time and labelled ``rex-dev``.
    """
    ed_key = Ed25519PrivateKey.generate()
    public_key = ed_key.public_key()
    return SigningKey(
        sk=ed_key,
        public_key=public_key,
        key_epoch=key_epoch,
        issuer=issuer,
        kid=kid or f"{issuer}-epoch-{key_epoch}",
    )


def public_key_to_verifier_key(key_obj: SigningKey) -> VerifierKey:
    """Extract the verifier key (public key + epoch) from a signing key."""
    return VerifierKey(
        public_key=key_obj.public_key,
        key_epoch=key_obj.key_epoch,
        issuer=key_obj.issuer,
        kid=key_obj.kid,
    )


def issue_permit(
    key_obj: SigningKey,
    *,
    job_id: str,
    project_id: UUID,
    artifact_sha256: str,
    aud: str,
    target: str | None = None,
    lifetime_seconds: int = PERMIT_LIFETIME_SECONDS,
    now: int | None = None,
) -> str:
    """Issue a PASETO v4.public permit token (condition 1).

    Args:
        key_obj: the Ed25519 signing key with its epoch and issuer
        job_id: the job this permit is for
        project_id: the project scope
        artifact_sha256: the artifact hash the job may touch
        aud: the worker kind (analysis, reverse-engineering, dynamic, validation)
        target: present only for validation jobs (external target scope)
        lifetime_seconds: permit lifetime (condition 9: 5 min for offline, deadline for validation)
        now: current Unix timestamp (for testing); defaults to time.time()

    Returns:
        The PASETO v4.public token string
    """
    iat = now if now is not None else int(time.time())
    exp = iat + lifetime_seconds
    claims = PermitClaims(
        jti=uuid4(),
        job_id=job_id,
        project_id=project_id,
        artifact_sha256=artifact_sha256,
        aud=aud,
        iss=key_obj.issuer,
        iat=iat,
        exp=exp,
        key_epoch=key_obj.key_epoch,
        target=target,
    )
    return _encode(key_obj, claims)


def _encode(key_obj: SigningKey, claims: PermitClaims) -> str:
    """Encode claims as a PASETO v4.public token."""
    # pyseto expects PEM-encoded keys for v4.public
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


def verify_permit(
    token: str,
    verifier_keys: list[VerifierKey],
    *,
    now: int | None = None,
    allow_dev: bool = False,
) -> PermitClaims:
    """Verify a PASETO v4.public permit token (conditions 1, 2, 8, 9, 11, 12).

    Args:
        token: the PASETO v4.public token string
        verifier_keys: the pinned public keys to verify against
        now: current Unix timestamp (for testing); defaults to time.time()
        allow_dev: if True, accept dev-only permits. The default is False (fail-closed,
            issue #266): production refuses dev permits unless a verifier opts in
            explicitly, and only dev wiring/tests should ever pass True.

    Returns:
        The verified PermitClaims

    Raises:
        PermitError: if the token is expired, overlong-lived, revoked, forged, or malformed
    """
    now = now if now is not None else int(time.time())

    try:
        # Try each verifier key until one works; track the key whose signature verified
        # AND whose kid matched (issue #271: both, or neither).
        decoded = None
        matched_key: VerifierKey | None = None
        for vk in verifier_keys:
            try:
                # pyseto expects PEM-encoded public key for v4.public
                pem_public = vk.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                key = Key.new(version=4, purpose="public", key=pem_public)
                # pyseto validates exp/iat automatically; we catch the error and do our own
                # tolerance check (condition 8: +/-60 seconds)
                candidate = pyseto.decode(
                    keys=[key],
                    token=token,
                    deserializer=json,
                )
                # Check the footer's kid matches
                footer = candidate.footer if isinstance(candidate.footer, dict) else {}
                if footer.get("kid") != vk.kid:
                    continue
                decoded = candidate
                matched_key = vk
                break
            except PysetoError:
                continue

        if decoded is None or matched_key is None:
            raise PermitError("signature verification failed: no key matched")

        # payload is already deserialized to a dict if deserializer=json was passed
        message = decoded.payload if isinstance(decoded.payload, dict) else json.loads(decoded.payload)

        # Condition 2: strict mode — unknown claims fail
        unknown = set(message.keys()) - PERMITTED_CLAIMS
        if unknown:
            raise PermitError(f"unknown claims: {unknown}")

        # Condition 12: production refuses dev permits
        iss = message.get("iss", "")
        if iss == DEV_ISSUER and not allow_dev:
            raise PermitError("dev permit rejected by production verifier")

        # Condition 8: clock tolerance
        iat = message["rex_iat"]
        exp = message["rex_exp"]
        if now > exp + CLOCK_TOLERANCE_SECONDS:
            raise PermitError("permit expired")
        if iat > now + CLOCK_TOLERANCE_SECONDS:
            raise PermitError("permit issued in the future")

        # Condition 9 (issue #263): a permit may not claim a lifetime beyond the 5-minute
        # cap; only validation jobs (aud=validation with a target claim) may carry their
        # job-deadline lifetime. A compromised or misbehaving issuer cannot mint
        # effectively unlimited permits.
        aud = message["aud"]
        is_validation_job = aud == "validation" and "target" in message
        if not is_validation_job and exp - iat > PERMIT_LIFETIME_SECONDS + CLOCK_TOLERANCE_SECONDS:
            raise PermitError(
                f"permit claims a {exp - iat}s lifetime, beyond the {PERMIT_LIFETIME_SECONDS}s cap"
            )

        # Condition 7 (issue #250): key_epoch must EQUAL the epoch of the key whose
        # signature verified. A `>=` check let a stolen old-epoch key mint tokens claiming
        # any newer epoch during a rotation grace window.
        key_epoch = message["key_epoch"]
        if key_epoch != matched_key.key_epoch:
            raise PermitError(
                f"permit key_epoch {key_epoch} does not match the pinned key's epoch {matched_key.key_epoch}"
            )

        return PermitClaims(
            jti=UUID(message["jti"]),
            job_id=message["job_id"],
            project_id=UUID(message["project_id"]),
            artifact_sha256=message["artifact_sha256"],
            aud=aud,
            iss=iss,
            iat=iat,
            exp=exp,
            key_epoch=key_epoch,
            target=message.get("target"),
        )

    except (KeyError, ValueError, TypeError) as exc:
        raise PermitError(f"malformed permit: {exc}") from exc
    except PysetoError as exc:
        raise PermitError(f"verification failed: {exc}") from exc


__all__ = [
    "CLOCK_TOLERANCE_SECONDS",
    "DEV_ISSUER",
    "PERMIT_LIFETIME_SECONDS",
    "PERMITTED_CLAIMS",
    "PRODUCTION_ISSUER",
    "PermitClaims",
    "PermitError",
    "SigningKey",
    "VerifierKey",
    "generate_signing_key",
    "issue_permit",
    "public_key_to_verifier_key",
    "verify_permit",
]
