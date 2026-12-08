"""Regression tests for container image security (issue #27, hard rules 11, 14).

These tests verify the security properties of REX's Dockerfiles at the source level:
the Dockerfile itself, not a built image, because the Dockerfile is the source of truth
for what goes into the image and a built image needs Docker (not available in every CI
worker or developer machine).

What is checked:

  DF-PIN      every FROM line pins a base image by @sha256: digest (hard rule 14)
  DF-NONROOT  the runtime stage has a USER directive that is not root (hard rule 14)
  DF-MINIMAL  base images are slim or alpine variants, not full distributions
  DF-NOCRYPTO no custom crypto: no openssl/gpg key generation, no self-signed certs (rule 11)

The real Dockerfile (``services/api/Dockerfile``) must pass. A mutated copy that breaks
each rule must fail with the right code.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO / "services" / "api" / "Dockerfile"

FROM_RE = re.compile(r"^\s*FROM\s+(\S+)", re.MULTILINE)
USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.MULTILINE)
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\b")
MINIMAL_TAGS = ("slim", "alpine", "distroless")


def tag_of(ref: str) -> str:
    """Extract the tag from an image reference, stripping the digest.

    ``python:3.15.2-slim@sha256:...`` -> ``3.15.2-slim``
    ``ghcr.io/astral-sh/uv:0.13.12@sha256:...`` -> ``0.13.12``
    ``python@sha256:...`` -> ```` (no tag)
    """
    no_digest = ref.split("@")[0]
    if ":" not in no_digest:
        return ""
    return no_digest.rsplit(":", 1)[-1]


def findings(text: str) -> list[str]:
    """Return the security findings for a Dockerfile's text."""
    found: list[str] = []
    from_matches = list(FROM_RE.finditer(text))
    for i, match in enumerate(from_matches):
        image = match.group(1)
        ref = image.split(" AS ")[0].split(" as ")[0]
        if not DIGEST_RE.search(ref):
            found.append(f"DF-PIN: base image {ref!r} is not pinned by sha256 digest")
        # DF-MINIMAL applies only to the final (runtime) stage: build stages may use
        # full images for tooling (uv, compilers). The last FROM is what ships.
        if i == len(from_matches) - 1:
            tag = tag_of(ref)
            if tag and not any(s in tag.lower() for s in MINIMAL_TAGS):
                found.append(
                    f"DF-MINIMAL: runtime base image {ref!r} is not a minimal variant ({'/'.join(MINIMAL_TAGS)})"
                )
    # Non-root: the last USER directive must not be root (0 or root).
    users = USER_RE.findall(text)
    if not users:
        found.append("DF-NONROOT: no USER directive; the image runs as root")
    elif users[-1] in ("0", "0:0", "root"):
        found.append(f"DF-NONROOT: the final USER is {users[-1]!r} (root)")
    # No custom crypto: no inline key generation or self-signed cert creation.
    if re.search(r"\bopenssl\s+(req|genrsa|genpkey|x509)\b", text):
        found.append("DF-CRYPTO: openssl key/cert generation in a Dockerfile (rule 11: no custom crypto)")
    if re.search(r"\bgpg\s+--generate-key\b", text):
        found.append("DF-CRYPTO: gpg key generation in a Dockerfile (rule 11: no custom crypto)")
    return found


def codes(found: list[str]) -> set[str]:
    return {f.split(":")[0] for f in found}


# --- the real Dockerfile passes --------------------------------------------------------------------


def test_the_real_dockerfile_has_no_findings() -> None:
    assert DOCKERFILE.is_file(), "services/api/Dockerfile must exist"
    found = findings(DOCKERFILE.read_text(encoding="utf-8"))
    assert not found, "\n".join(found)


# --- each broken rule is caught --------------------------------------------------------------------


def test_an_unpinned_base_image_is_a_finding() -> None:
    text = "FROM python:3.15.2-slim\nUSER 10001\n"
    found = findings(text)
    assert "DF-PIN" in codes(found)


def test_a_pinned_base_image_passes() -> None:
    text = (
        "FROM python:3.15.2-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER 10001\n"
    )
    assert "DF-PIN" not in codes(findings(text))


def test_running_as_root_is_a_finding() -> None:
    text = (
        "FROM python:3.15.2-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER root\n"
    )
    found = findings(text)
    assert "DF-NONROOT" in codes(found)


def test_no_user_directive_is_a_finding() -> None:
    text = "FROM python:3.15.2-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    found = findings(text)
    assert "DF-NONROOT" in codes(found)


def test_a_non_root_user_passes() -> None:
    text = "FROM python:3.15.2-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER 10001:10001\n"
    assert "DF-NONROOT" not in codes(findings(text))


def test_a_full_base_image_is_a_finding() -> None:
    text = "FROM python:3.15.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER 10001\n"
    found = findings(text)
    assert "DF-MINIMAL" in codes(found)


def test_a_build_stage_with_a_non_minimal_image_is_not_a_finding() -> None:
    """Build stages may use full images for tooling; only the runtime stage must be minimal."""
    text = (
        "FROM ghcr.io/astral-sh/uv:0.13.12@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS uv\n"
        "FROM python:3.15.2-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "USER 10001\n"
    )
    assert "DF-MINIMAL" not in codes(findings(text))


def test_openssl_key_generation_is_a_finding() -> None:
    text = (
        "FROM python:3.15.2-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem\n"
        "USER 10001\n"
    )
    found = findings(text)
    assert "DF-CRYPTO" in codes(found)


def test_the_last_user_wins() -> None:
    """A Dockerfile that switches to root at the end is still root."""
    text = (
        "FROM python:3.15.2-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "USER 10001\nUSER root\n"
    )
    found = findings(text)
    assert "DF-NONROOT" in codes(found)
