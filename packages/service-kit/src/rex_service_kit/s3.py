"""Real S3-compatible storage client (issue #49/#77): AWS Signature Version 4, stdlib only.

Talks to any S3-compatible endpoint — Versity S3 Gateway in the dev stack and the lab
(ADR-0007). The signature scheme is the proven AWS SigV4 (hash signing with HMAC-SHA256,
rule 11: vetted primitives only). Every request is signed; nothing anonymous.

- ``put_object`` / ``get_object`` / ``object_exists`` implement the ObjectStorage protocol.
- ``stream_put`` implements the StreamingStorage protocol for ingestion (#50): the SHA-256
  is computed on the stream while it uploads, memory stays bounded.
- ``presign_get`` builds a SigV4 query-string presigned URL (ADR-0007: workers get one
  short-lived link per job, no storage credentials).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from rex_service_kit.isolation import storage_key
from rex_service_kit.storage import QUARANTINE_BUCKET

_REGION = "us-east-1"
_SERVICE = "s3"


class S3Error(Exception):
    """Raised when the S3 endpoint refuses or fails a request."""


def _object_path(bucket: str, key: str) -> str:
    """``/<bucket>/<key>`` with every path segment URI-encoded (issue #300).

    An S3 object key travels inside the request path, and the server percent-decodes
    it on arrival. Sending the key raw meant the validator's view of the key and the
    object store's decoded view could differ — a space crashed the HTTP client
    (InvalidURL -> an unhandled 500 through the API), non-ASCII broke the signature
    with a raw codec error, and a literal ``%2f`` arrived as a path separator the key
    validator never approved. SigV4 also requires the canonical URI to be the
    URI-encoded path, so encoding here fixes both the wire form and the signature in
    one place: ``urllib.parse.quote`` with ``safe='/'`` keeps the segment separator
    and everything RFC 3986 calls unreserved, and escapes every other byte as UTF-8
    percent-triplets — the encoded path round-trips byte-exact through any
    S3-compatible server.
    """
    return f"/{urllib.parse.quote(bucket, safe='')}/{urllib.parse.quote(key, safe='/')}"


def _hmac(key: bytes, value: str) -> bytes:
    return hmac.new(key, value.encode(), hashlib.sha256).digest()


def _signing_key(secret: str, date: str) -> bytes:
    key = f"AWS4{secret}".encode()
    for part in (date, _REGION, _SERVICE, "aws4_request"):
        key = _hmac(key, part)
    return key


def _signature(secret: str, date: str, to_sign: str) -> str:
    return hmac.new(_signing_key(secret, date), to_sign.encode(), hashlib.sha256).hexdigest()


class S3Storage:
    """A signed S3 client for one endpoint. Safe to share across requests.

    ``default_bucket`` scopes ``stream_put`` (the ingestion protocol passes a key only);
    the ObjectStorage protocol methods always take the bucket explicitly.
    """

    def __init__(
        self,
        endpoint: str,
        access_key: str,
        secret_key: str,
        *,
        default_bucket: str = QUARANTINE_BUCKET,
        timeout: float = 60.0,
    ) -> None:
        # endpoint like http://127.0.0.1:18333 (no trailing slash, no bucket in the path)
        self._endpoint = endpoint.rstrip("/")
        self._host = urllib.parse.urlsplit(self._endpoint).netloc
        self._access = access_key
        self._secret = secret_key
        self._bucket = default_bucket
        self._timeout = timeout

    # --- request core ---------------------------------------------------------------------------------

    def _request(
        self, method: str, path: str, body: bytes | Any = b"", headers: dict[str, str] | None = None
    ) -> tuple[int, bytes]:
        """One signed request; returns (status, body).

        ``body`` may be a bytes payload or a file-like object (issue #273): a
        file object is streamed off disk by the HTTP layer and the request is
        signed ``UNSIGNED-PAYLOAD`` (the caller sets ``x-amz-content-sha256``
        accordingly; this method never materialises a file body in RAM).
        """
        if isinstance(body, (bytes, bytearray)):
            payload_hash = hashlib.sha256(body).hexdigest()
            data = bytes(body) if body else (body if method in {"PUT", "POST"} else None)
        else:
            payload_hash = "UNSIGNED-PAYLOAD"
            data = body  # a file-like object: urllib streams it, Content-Length is required
        signed_headers = {
            "Host": self._host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ"),
            **(headers or {}),
        }
        authorization = self._authorization(method, path, signed_headers, payload_hash)
        try:
            request = urllib.request.Request(
                f"{self._endpoint}{path}",
                data=data,
                method=method,
                headers={**signed_headers, "Authorization": authorization},
            )
        except ValueError as exc:
            # a URL construction failure (control characters, non-ASCII) must surface as
            # S3Error — the API routes map it to 502/413/422 — never as an unhandled 500 (#300)
            raise S3Error(f"s3 request could not be built: {exc}") from exc
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()
        except (urllib.error.URLError, OSError) as exc:
            raise S3Error(f"s3 request failed: {exc}") from exc

    def _authorization(self, method: str, path: str, headers: dict[str, str], payload_hash: str) -> str:
        amz_date = headers["x-amz-date"]
        date = amz_date[:8]
        signed_names = ";".join(sorted(name.lower() for name in headers))
        canonical_headers = "".join(f"{name.lower()}:{headers[name]}\n" for name in sorted(headers, key=str.lower))
        canonical = f"{method}\n{path}\n\n{canonical_headers}\n{signed_names}\n{payload_hash}"
        scope = f"{date}/{_REGION}/{_SERVICE}/aws4_request"
        to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
        signature = _signature(self._secret, date, to_sign)
        return (
            f"AWS4-HMAC-SHA256 Credential={self._access}/{scope}, SignedHeaders={signed_names}, Signature={signature}"
        )

    # --- ObjectStorage protocol -----------------------------------------------------------------------

    async def put_object(self, bucket: str, key: str, data: bytes) -> str:
        """Store bytes; returns the SHA-256 of the bytes (the address the API hands around).

        A fresh volume has no product buckets yet: a 404 NoSuchBucket provisions the bucket once
        and retries the put (first upload into an empty Versity otherwise fails, compose E2E #77).
        """

        async def put() -> tuple[int, bytes]:
            return await asyncio.to_thread(self._request, "PUT", _object_path(bucket, key), data)

        status, body = await put()
        if status == 404:
            await self.ensure_bucket(bucket)
            status, body = await put()
        if status not in {200, 201}:
            raise S3Error(f"put {bucket}/{key}: status {status}: {body[:200]!r}")
        return hashlib.sha256(data).hexdigest()

    async def ensure_bucket(self, bucket: str) -> None:
        """Create the bucket (PUT /<bucket>); idempotent, an existing bucket answers 409."""

        async def job() -> tuple[int, bytes]:
            return await asyncio.to_thread(self._request, "PUT", f"/{bucket}")

        status, body = await job()
        if status not in {200, 201, 409}:
            raise S3Error(f"create bucket {bucket}: status {status}: {body[:200]!r}")

    async def get_object(self, bucket: str, key: str) -> bytes:
        status, body = await asyncio.to_thread(self._request, "GET", _object_path(bucket, key))
        if status != 200:
            raise S3Error(f"get {bucket}/{key}: status {status}")
        return body

    async def object_exists(self, bucket: str, key: str) -> bool:
        status, _ = await asyncio.to_thread(self._request, "HEAD", _object_path(bucket, key))
        return status == 200

    async def presign_get(self, bucket: str, key: str, expires_in: int) -> str:
        """A short-lived SigV4 presigned URL (ADR-0007: one link per job, no credentials)."""
        now = datetime.now(tz=UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date = amz_date[:8]
        scope = f"{date}/{_REGION}/{_SERVICE}/aws4_request"
        query = {
            "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
            "X-Amz-Credential": f"{self._access}/{scope}",
            "X-Amz-Date": amz_date,
            "X-Amz-Expires": str(expires_in),
            "X-Amz-SignedHeaders": "host",
        }
        canonical_query = "&".join(f"{k}={urllib.parse.quote(v, safe='')}" for k, v in query.items())
        encoded = _object_path(bucket, key)
        canonical = f"GET\n{encoded}\n{canonical_query}\nhost:{self._host}\n\nhost\nUNSIGNED-PAYLOAD"
        to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
        signature = _signature(self._secret, date, to_sign)
        return f"{self._endpoint}{encoded}?{canonical_query}&X-Amz-Signature={signature}"

    # --- StreamingStorage protocol (issue #50) --------------------------------------------------------

    async def stream_put(self, key: str, stream: Any, expected_size: int) -> int:
        """Upload a stream with bounded memory; the SHA-256 is computed while streaming.

        ``stream`` is a sync iterator of bytes chunks (the ingestion protocol). The body
        is spooled to a disk-backed temporary file, and the FILE OBJECT — never a full
        in-RAM copy (issue #273) — is handed to the HTTP layer: the request is signed as
        ``UNSIGNED-PAYLOAD`` (the streaming SigV4 form, the same one the presigned path
        uses) with an explicit ``Content-Length``. The integrity re-hash re-reads the
        spool in chunks, so a 2 GB upload keeps resident memory flat.
        """
        import tempfile

        digest = hashlib.sha256()
        written = 0
        with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as spool:
            for chunk in stream:
                if not isinstance(chunk, (bytes, bytearray)):
                    raise S3Error("the upload stream must yield bytes chunks")
                digest.update(chunk)
                spool.write(chunk)
                written += len(chunk)
                if written > expected_size:
                    raise S3Error(f"stream exceeded the expected size {expected_size}")
            spool.seek(0)

            headers = {
                "Content-Length": str(written),
                "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
            }

            async def job() -> tuple[int, bytes]:
                # rewind before every attempt: the first request consumes the
                # file object, and the 404-retry must send the body again
                spool.seek(0)
                return await asyncio.to_thread(
                    self._request,
                    "PUT",
                    _object_path(self._bucket, key),
                    spool,  # the file object: the HTTP layer streams it off disk
                    headers,
                )

            status, response = await job()
            if status == 404:  # fresh volume: provision the bucket, then retry once (compose E2E #77)
                await self.ensure_bucket(self._bucket)
                status, response = await job()
            if status not in {200, 201}:
                raise S3Error(f"stream put {key}: status {status}: {response[:200]!r}")
            # Integrity: re-hash the spool in chunks (RAM-bounded) and compare with
            # the digest computed while streaming.
            spool.seek(0)
            verify = hashlib.sha256()
            while True:
                chunk = spool.read(1024 * 1024)
                if not chunk:
                    break
                verify.update(chunk)
            if digest.hexdigest() != verify.hexdigest():
                raise S3Error("internal sha256 mismatch — the spool lost bytes")
        return written


def project_artifact_key(project_id: UUID, artifact_id: str) -> str:
    """The canonical storage key for one artifact (rule 10: project-scoped prefix)."""
    return storage_key(project_id, artifact_id)


__all__ = ["S3Error", "S3Storage", "project_artifact_key"]
