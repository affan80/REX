"""Hardening tests for the logging redaction, from the independent review of issue #42.

Each test is a finding from that review: a way a secret could leak, a line could break, or the
pipeline could be slowed down by hostile input. Secrets are generated at run time.
"""

from __future__ import annotations

import base64
import dataclasses
import io
import json
import logging
import secrets
import string
import time
from collections import namedtuple
from collections.abc import Callable, Iterator
from typing import Any

import pytest
import structlog
from pydantic import BaseModel
from rex_shared_config import REDACTED, configure_logging, get_logger, scrub_text

ALNUM = string.ascii_letters + string.digits


def rand(n: int) -> str:
    return "".join(secrets.choice(ALNUM) for _ in range(n))


@pytest.fixture
def logs() -> Iterator[Callable[[], str]]:
    stream = io.StringIO()
    configure_logging("test-service", "DEBUG", stream)
    yield stream.getvalue
    logging.getLogger().handlers.clear()
    structlog.reset_defaults()
    structlog.contextvars.clear_contextvars()


def lines_of(output: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in output.splitlines() if line.strip()]


# --- finding 1: the output must always be valid JSON, and quotes must not hide a leak ----------------


@pytest.mark.parametrize(
    "template",
    [
        'password="{s}"',
        "password='{s}'",
        'login failed: password="abc def" then token="{s}"',
        'm=password="abc {s}',
        'token=abc"{s}',
        'say "hello" and password={s}',
        "back\\slash password={s}\\",
        '{{"password": "{s}", "n": 1}}',
        "tab\tseparated\tpassword={s}\tend",
    ],
)
def test_every_line_stays_valid_json_and_keeps_secrets_out(logs: Callable[[], str], template: str) -> None:
    value = rand(24)
    message = template.format(s=value)
    log = get_logger("t")
    log.info(message)
    log.info("with field", detail=message)
    try:
        raise RuntimeError(message)
    except RuntimeError:
        log.exception("failed")
    logging.getLogger("lib").warning(message)
    records = lines_of(logs())  # json.loads raises if any line is broken
    assert len(records) == 4
    assert value not in logs()


# --- finding 2: no quadratic time on hostile input ---------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "eyJ" * 300_000,
        "eyJ" + "a" * 900_000,
        "eyJaaaa." * 100_000,
        "ghp_" * 200_000,
        "sk-" * 300_000,
        "Bearer " * 120_000,
        ("-----BEGIN " + "PRIVATE KEY-----") * 30_000,
    ],
    ids=["eyJ-repeated", "eyJ-long-run", "eyJ-dots", "ghp-repeated", "sk-repeated", "bearer-repeated", "pem-starts"],
)
def test_scrubbing_hostile_input_takes_linear_time(text: str) -> None:
    started = time.perf_counter()
    scrub_text(text)
    assert time.perf_counter() - started < 3.0


# --- finding 3: numeric secrets ----------------------------------------------------------------------


@pytest.mark.parametrize("key", ["password", "pin", "otp", "token", "api_key", "passcode", "secret"])
@pytest.mark.parametrize("value", [123456789, 7.5, 482913])
def test_numeric_secrets_under_sensitive_keys_are_hidden(logs: Callable[[], str], key: str, value: float) -> None:
    get_logger("t").info("call", **{key: value})
    record = lines_of(logs())[0]
    assert record[key] == "[REDACTED]"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("tokens_used", 5),
        ("token_count", 7),
        ("max_tokens", 4096),
        ("password_length", 12),
        ("token_limit", 100),
        ("secret_age", 3),
    ],
)
def test_counters_named_after_secrets_are_kept(logs: Callable[[], str], key: str, value: int) -> None:
    get_logger("t").info("call", **{key: value})
    assert lines_of(logs())[0][key] == value


def test_numbers_in_text_after_a_sensitive_word_are_hidden() -> None:
    assert "1234" not in scrub_text("password=1234")
    assert "123456" not in scrub_text('{"password": 123456}')
    assert scrub_text("tokens_used=5 token_count: 7") == "tokens_used=5 token_count: 7"


# --- finding 4: delimiters inside a secret -----------------------------------------------------------


@pytest.mark.parametrize("separator", [",", ";", ")", "]", "}", ":", "/"])
def test_a_password_value_containing_a_delimiter_is_hidden_whole(logs: Callable[[], str], separator: str) -> None:
    tail = rand(20)
    get_logger("t").info(f"password=ab{separator}{tail}")
    assert tail not in logs()


@pytest.mark.parametrize("arrow", ["=>", ":=", " => ", " := "])
def test_arrow_style_pairs_are_hidden(arrow: str) -> None:
    value = rand(20)
    assert value not in scrub_text(f"password{arrow}{value}")


def test_a_password_with_at_signs_in_a_url_is_hidden_whole() -> None:
    value = rand(20)
    assert value not in scrub_text(f"https://user:p@{value}@example.test/path")


def test_a_url_without_credentials_is_left_alone() -> None:
    assert scrub_text("http://localhost:8080/health") == "http://localhost:8080/health"
    assert scrub_text("see https://example.test/a@b for details") == "see https://example.test/a@b for details"


# --- finding 5: alphabetic credentials ---------------------------------------------------------------


def test_a_long_alphabetic_bearer_credential_is_hidden() -> None:
    value = "".join(secrets.choice(string.ascii_letters) for _ in range(32))
    assert value not in scrub_text(f"Authorization: Bearer {value}")


def test_a_paseto_permit_token_is_redacted() -> None:
    """Issue #249: PASETO v4 tokens are replayable credentials until they expire.

    Only JWTs were scrubbed before; a leaked permit token (v4.public.<payload>.<footer>)
    survived scrubbing and could be replayed within its lifetime.
    """
    payload = base64.urlsafe_b64encode(b'{"rex_iat": 1766500000}').decode().rstrip("=")
    footer = base64.urlsafe_b64encode(b'{"kid": "k-1"}').decode().rstrip("=")
    token = f"v4.public.{payload}.{footer}"
    redacted = scrub_text(f"permit issued: {token}")
    assert token not in redacted
    assert "v4.public" not in redacted
    assert REDACTED in redacted


@pytest.mark.parametrize(
    "token",
    [
        "v4.public." + "A" * 100,  # footerless
        "v4.local." + "B" * 60,  # local (encrypted) form
        "v4.public.not-a-real-token",  # the exploit-probe shape
    ],
    ids=["footerless", "local", "probe-shape"],
)
def test_paseto_shapes_are_redacted(token: str) -> None:
    assert token not in scrub_text(f"token={token}")


def test_prose_mentioning_the_paseto_prefix_is_kept() -> None:
    """'v4.public' in prose (no payload after the dot) is not a credential."""
    assert scrub_text("permits are v4.public tokens") == "permits are v4.public tokens"


def test_prose_after_bearer_is_kept() -> None:
    assert scrub_text("Bearer authentication is required") == "Bearer authentication is required"


# --- finding 6: configuration errors -----------------------------------------------------------------


@pytest.mark.parametrize("level", [None, 10, ["INFO"], "LOUD", ""])
def test_a_bad_log_level_is_a_clear_value_error(level: object) -> None:
    with pytest.raises(ValueError, match="log level"):
        configure_logging("svc", level)  # type: ignore[arg-type]


# --- hardening of the known limits ---------------------------------------------------------------------

MORE_SENSITIVE_KEYS = [
    "otp",
    "pin",
    "sid",
    "dsn",
    "database_url",
    "connection_string",
    "session_id",
    "x-amz-security-token",
    "AccountKey",
    "pwd",
    "passcode",
    "creds",
    "ｐａｓｓｗｏｒｄ",
    "pass​word",
    "to​ken",
]


@pytest.mark.parametrize("key", MORE_SENSITIVE_KEYS)
def test_more_sensitive_key_spellings_are_hidden(logs: Callable[[], str], key: str) -> None:
    value = rand(20)
    get_logger("t").info("call", **{key: value})
    assert value not in logs()


@pytest.mark.parametrize(
    "text",
    [
        "AccountKey={s}",
        "sig={s}",
        "pwd={s}",
        "Pass={s}",
        "Server=db;Password={s};Database=x",
        "https://acct.blob.core.windows.net/c?sig={s}&sv=1",
    ],
)
def test_more_pair_forms_in_text_are_hidden(text: str) -> None:
    value = rand(24)
    assert value not in scrub_text(text.format(s=value))


def test_a_pgp_private_key_block_is_hidden() -> None:
    body = rand(60)
    # Built from parts so this file itself does not contain a private-key-shaped block (the secret scanner has no allowlist).
    begin, end = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----", "-----END " + "PGP PRIVATE KEY BLOCK-----"
    block = f"{begin}\n\n{body}\n{end}"
    assert body not in scrub_text(f"key: {block}")


Pair = namedtuple("Pair", ["token", "name"])  # noqa: PYI024 - a namedtuple is the case under test


@dataclasses.dataclass
class Holder:
    password: str
    name: str


class Model(BaseModel):
    api_key: str
    name: str


@pytest.mark.parametrize(
    "build",
    [
        lambda s: Pair(s, "x"),
        lambda s: Holder(s, "x"),
        lambda s: Model(api_key=s, name="x"),
        lambda s: [Pair(s, "x")],
        lambda s: {"a": Holder(s, "x")},
    ],
    ids=["namedtuple", "dataclass", "pydantic_model", "list_of_namedtuple", "dict_of_dataclass"],
)
def test_structured_objects_are_redacted_by_field_name(logs: Callable[[], str], build: Callable[[str], Any]) -> None:
    value = rand(24)
    get_logger("t").info("call", obj=build(value))
    output = logs()
    assert value not in output
    assert '"name": "x"' in output, "the non-secret fields should survive"
