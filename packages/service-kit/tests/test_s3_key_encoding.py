"""S3 object keys travel URI-encoded on the wire (issue #300).

The client embedded the key raw in the request URL and the SigV4 canonical URI.
A space crashed the HTTP client (InvalidURL -> unhandled 500 through the API),
non-ASCII broke the signing (raw codec error leaked as 422), and a ``%2f`` was
decoded by the server into a path separator the key validator never saw — the
canonicalization-mismatch class issue #274 closed on the validator side. The
contract pinned here: the wire path is the URI-encoded form of the key (every
segment, ``/`` preserved), the signature is computed over that same encoded
canonical URI, and hostile-but-legal keys round-trip byte-exact.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import threading
import urllib.parse

import pytest
from rex_service_kit.s3 import S3Storage

REGION = "us-east-1"
SERVICE = "s3"
ACCESS = "test-access"
SECRET = "test-secret"


class _RecordingS3(http.server.BaseHTTPRequestHandler):
    """A minimal S3 stand-in: records the request, always answers 200 (409 for repeats)."""

    seen: list[tuple[str, str, dict[str, str]]] = []
    server_side_secret = SECRET

    def do_PUT(self) -> None:  # noqa: N802
        self._record("PUT")

    def do_GET(self) -> None:  # noqa: N802
        self._record("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._record("HEAD")

    def _record(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)  # drain the body so the connection stays reusable
        _RecordingS3.seen.append((method, self.path, {k.lower(): v for k, v in self.headers.items()}))
        self.send_response(200)
        self.send_header("ETag", '"stub"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture()
def stub_s3(monkeypatch: pytest.MonkeyPatch):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingS3)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{server.server_address[1]}"
    _RecordingS3.seen.clear()
    yield endpoint
    server.shutdown()
    server.server_close()


def _expected_signature(method: str, canonical_path: str, headers: dict[str, str], signed_names: str) -> str:
    """The SigV4 signature the client MUST have produced for this request (signed headers only)."""
    date = headers["x-amz-date"]
    scope = f"{date[:8]}/{REGION}/{SERVICE}/aws4_request"
    names = signed_names.split(";")
    canonical_headers = "".join(f"{n}:{headers[n]}\n" for n in names)
    payload_hash = headers["x-amz-content-sha256"]
    canonical = f"{method}\n{canonical_path}\n\n{canonical_headers}\n{signed_names}\n{payload_hash}"
    key = f"AWS4{SECRET}".encode()
    for part in (date[:8], REGION, SERVICE, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    to_sign = f"AWS4-HMAC-SHA256\n{date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    return hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()


def _wire_path(endpoint: str) -> str:
    method, path, headers = _RecordingS3.seen[-1]
    auth = headers["authorization"]
    signature = auth.split("Signature=")[-1]
    signed_names = auth.split("SignedHeaders=")[-1].split(",")[0]
    assert signature == _expected_signature(method, path, headers, signed_names), (
        f"signature mismatch: the canonical URI the client signed ({path!r}) is not the path on the wire"
    )
    return path


def test_a_key_with_a_space_travels_percent_encoded_and_signs_the_encoded_canonical_uri(stub_s3) -> None:
    storage = S3Storage(stub_s3, ACCESS, SECRET)
    import asyncio

    asyncio.run(storage.put_object("rex-quarantine", "probe/a b.bin", b"x"))
    assert _wire_path(stub_s3) == "/rex-quarantine/probe/a%20b.bin"


def test_every_special_byte_is_encoded_but_slashes_are_preserved(stub_s3) -> None:
    storage = S3Storage(stub_s3, ACCESS, SECRET)
    import asyncio

    asyncio.run(storage.put_object("rex-quarantine", "probe/a?b#c%d/e.bin", b"x"))
    assert _wire_path(stub_s3) == "/rex-quarantine/probe/a%3Fb%23c%25d/e.bin"


def test_a_literal_percent_2f_does_not_become_a_path_separator(stub_s3) -> None:
    """`..%2f..` must travel as `..%252f..`: the server decodes it back to the literal key
    the validator approved — never into a traversal the validator never saw."""
    storage = S3Storage(stub_s3, ACCESS, SECRET)
    import asyncio

    asyncio.run(storage.put_object("rex-quarantine", "probe/..%2f..%2fpasswd", b"x"))
    assert _wire_path(stub_s3) == "/rex-quarantine/probe/..%252f..%252fpasswd"


def test_non_ascii_keys_encode_as_utf8_triplets(stub_s3) -> None:
    storage = S3Storage(stub_s3, ACCESS, SECRET)
    import asyncio

    asyncio.run(storage.put_object("rex-quarantine", "probe/é中.bin", b"x"))
    assert _wire_path(stub_s3) == f"/rex-quarantine/probe/{urllib.parse.quote('é中.bin', safe='/')}"


def test_get_head_and_presign_use_the_same_encoded_path(stub_s3) -> None:
    storage = S3Storage(stub_s3, ACCESS, SECRET)
    import asyncio

    asyncio.run(storage.get_object("rex-quarantine", "probe/a b.bin"))
    assert _RecordingS3.seen[-1][1] == "/rex-quarantine/probe/a%20b.bin"

    asyncio.run(storage.object_exists("rex-quarantine", "probe/a b.bin"))
    assert _RecordingS3.seen[-1][1] == "/rex-quarantine/probe/a%20b.bin"

    url = asyncio.run(storage.presign_get("rex-quarantine", "probe/a b.bin", 60))
    assert "/rex-quarantine/probe/a%20b.bin?" in url
    assert " " not in url


def test_an_unexpected_url_construction_failure_is_an_s3_error_not_a_crash(stub_s3, monkeypatch) -> None:
    """No key shape may escape as an unhandled exception — the route maps S3Error to 502/413/422."""
    storage = S3Storage(stub_s3, ACCESS, SECRET)

    import asyncio

    import rex_service_kit.s3 as s3_module

    def _explode(*args: object, **kwargs: object) -> None:
        raise ValueError("boom")

    monkeypatch.setattr(s3_module.urllib.request, "Request", _explode)
    with pytest.raises(s3_module.S3Error):
        asyncio.run(storage.put_object("rex-quarantine", "probe/x.bin", b"x"))
