"""Executor image admission — what may run a job's sandbox (issue #276).

The execution permit verifies the *job*, never the *executor*: a mutable tag,
a redeploy, or a registry compromise would silently change the code that
executes with the job's privileges. Admission closes that gap before the
first ``docker run``:

- the image reference MUST be digest-pinned (``name@sha256:<64 hex>``) —
  the same rule 14 the k3s stack enforces on third-party images, applied to
  our own executor;
- an optional ``allowed_digests`` allow-list pins the exact executor build
  the operator provisioned;
- an optional :class:`CosignVerifier` verifies a signature over the image
  (the CI keyless flow via the ``cosign`` binary) before anything launches.

A refusal is a configuration error, not a transient failure: the job is
refused (``rex.job.refused.v1``) and the sandbox is never specified.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from typing import Protocol

# name@sha256:<64 lowercase hex> — the digest part is checked separately so a
# tag may optionally precede it (``repo:tag@sha256:...``), but a plain
# mutable-tag reference (``repo:dev``) never matches.
DIGEST_PART = re.compile(r"sha256:([0-9a-f]{64})")


class ImageRefused(Exception):
    """The executor image was not admitted (issue #276)."""


class CosignVerifier(Protocol):
    """Verifies a signature over the executor image before launch."""

    def verify(self, image: str) -> None:
        """Raise :class:`ImageRefused` when the signature does not verify."""
        ...


class CosignBinaryVerifier:
    """Runs the ``cosign`` binary against the image (the CI keyless flow).

    A missing binary or a failed verification is a refusal — admission is
    fail-closed (hard rule 3): a verifier that cannot run never allows the
    launch through.
    """

    def __init__(self, binary: str = "cosign", timeout_seconds: int = 60) -> None:
        self._binary = binary
        self._timeout = timeout_seconds

    def verify(self, image: str) -> None:
        try:
            done = subprocess.run(
                [self._binary, "verify", image],
                capture_output=True,
                text=True,
                timeout=self._timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise ImageRefused(f"cosign binary {self._binary!r} is not available") from exc
        except subprocess.TimeoutExpired as exc:
            raise ImageRefused("cosign verification timed out") from exc
        if done.returncode != 0:
            raise ImageRefused(f"cosign verification failed: {(done.stderr or done.stdout)[:200]}")


@dataclass(frozen=True)
class ImageAdmission:
    """The executor admission gate (issue #276). Immutable; safe to share."""

    allowed_digests: tuple[str, ...] = ()
    cosign: CosignVerifier | None = field(default=None, compare=False)

    def admit(self, image: str) -> str:
        """Return the pinned digest when ``image`` is admitted; raise otherwise."""
        match = DIGEST_PART.search(image)
        if match is None:
            raise ImageRefused(
                f"executor image {image!r} is not digest-pinned — supply name@sha256:<digest> (rule 14, issue #276)"
            )
        digest = f"sha256:{match.group(1)}"
        if self.allowed_digests and digest not in self.allowed_digests:
            raise ImageRefused(f"executor image digest {digest} is not in the operator allow-list for {image!r}")
        if self.cosign is not None:
            self.cosign.verify(image)
        return digest


__all__ = ["CosignBinaryVerifier", "CosignVerifier", "ImageAdmission", "ImageRefused"]
