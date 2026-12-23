"""Regression tests for hard rule 9 (issue #42): secrets never reach the logs.

Every test logs through the real REX logging pipeline into an in-memory stream and inspects the
bytes that would be written. All secrets are generated at run time (random values in real-world
shapes); nothing secret-looking is committed. A leak means the secret, or any distinctive part of
it, appears anywhere in the output.
"""

from __future__ import annotations

import base64
import io
import json
import logging
import secrets
import string
from collections.abc import Callable, Iterator
from typing import Any

import pytest
import structlog
from opentelemetry.sdk.trace import TracerProvider
from pydantic import SecretStr
from rex_shared_config import configure_logging, get_logger

ALNUM = string.ascii_letters + string.digits


def rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def b64url(n: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(n)).decode().rstrip("=")


def make_jwt() -> tuple[str, list[str]]:
    parts = [b64url(24), b64url(40), b64url(32)]
    parts[0] = "eyJ" + parts[0]
    parts[1] = "eyJ" + parts[1]
    return ".".join(parts), parts


def make_pem() -> tuple[str, list[str]]:
    lines = [base64.b64encode(secrets.token_bytes(48)).decode() for _ in range(3)]
    # The header is assembled so this file holds no literal key header (scripts/check_repo_files.py scans it).
    dashes = "-----"
    header, footer = f"{dashes}BEGIN " + "PRIVATE KEY" + dashes, f"{dashes}END " + "PRIVATE KEY" + dashes
    return header + "\n" + "\n".join(lines) + "\n" + footer, lines


# name -> (secret text, distinctive pieces that must not survive)
def shaped_secrets() -> dict[str, tuple[str, list[str]]]:
    jwt, jwt_parts = make_jwt()
    pem, pem_lines = make_pem()
    github = "ghp_" + rand(36)
    fine = "github_pat_" + rand(22) + "_" + rand(59)
    aws = "AKIA" + rand(16, string.ascii_uppercase + string.digits)
    anthropic = "sk-ant-api03-" + rand(40, ALNUM + "-_")
    openai = "sk-" + rand(48)
    slack = f"xoxb-{rand(12, string.digits)}-{rand(12, string.digits)}-{rand(24)}"
    google = "AIza" + rand(35, ALNUM + "-_")
    bearer = rand(39) + secrets.choice(string.digits)  # a credential has a digit; plain words are prose
    url_password = rand(16)
    return {
        "github_pat": (github, [github[4:]]),
        "github_fine_grained": (fine, [fine[11:]]),
        "aws_access_key": (aws, [aws]),
        "anthropic_key": (anthropic, [anthropic[13:]]),
        "openai_key": (openai, [openai[3:]]),
        "slack_token": (slack, [slack[5:]]),
        "google_key": (google, [google[4:]]),
        "jwt": (jwt, [jwt, *jwt_parts]),
        "bearer_credential": (f"Bearer {bearer}", [bearer]),
        "pem_private_key": (pem, [*pem_lines]),
        "url_with_password": (f"https://deploy:{url_password}@git.example.test/repo.git", [url_password]),
    }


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


# --- the headline test ---------------------------------------------------------------------

SHAPED_PATHS: dict[str, Callable[[Any, str], None]] = {
    "keyword_field_with_an_ordinary_name": lambda log, s: log.info("call", detail=s),
    "inside_the_message_text": lambda log, s: log.info(f"calling the service with {s} now"),
    "multiline_message": lambda log, s: log.info(f"first line\n{s}\nthird line"),
    "nested_dict": lambda log, s: log.info("call", payload={"a": {"b": {"c": s}}}),
    "list": lambda log, s: log.info("call", items=["x", s, "y"]),
    "tuple": lambda log, s: log.info("call", items=("x", (s,))),
    "set": lambda log, s: log.info("call", items={s}),
    "bytes": lambda log, s: log.info("call", raw=s.encode()),
    "inside_a_repr": lambda log, s: log.info(
        "call", obj=type("Conn", (), {"__repr__": lambda self: f"Conn(dsn={s!r})"})()
    ),
    "exception_message": lambda log, s: _log_exception(log, f"upstream rejected {s}"),
    "exception_traceback": lambda log, s: _log_exception(log, s),
    "bound_context": lambda log, s: log.bind(ctx=s).info("call"),
    "dictionary_key": lambda log, s: log.info("call", payload={s: 1}),
}


def _log_exception(log: Any, message: str) -> None:
    try:
        raise RuntimeError(message)
    except RuntimeError:
        log.exception("failed")


@pytest.mark.parametrize("path", list(SHAPED_PATHS))
@pytest.mark.parametrize("kind", list(shaped_secrets()))
def test_secret_values_never_reach_logs(logs: Callable[[], str], kind: str, path: str) -> None:
    secret, pieces = shaped_secrets()[kind]
    SHAPED_PATHS[path](get_logger("t"), secret)
    output = logs()
    assert output.strip(), "nothing was logged"
    for piece in pieces:
        assert piece not in output, f"{kind} leaked through {path}"


STDLIB_PATHS: dict[str, Callable[[logging.Logger, str], None]] = {
    "message": lambda log, s: log.info("calling %s now" % s),  # noqa: UP031 - the % form is the point
    "percent_argument": lambda log, s: log.info("calling %s now", s),
    "extra": lambda log, s: log.info("call", extra={"detail": s}),
    "exception": lambda log, s: _stdlib_exception(log, s),
}


def _stdlib_exception(log: logging.Logger, secret: str) -> None:
    try:
        raise ValueError(f"bad value {secret}")
    except ValueError:
        log.exception("failed")


@pytest.mark.parametrize("path", list(STDLIB_PATHS))
@pytest.mark.parametrize("kind", list(shaped_secrets()))
def test_secrets_from_third_party_stdlib_loggers_never_reach_logs(
    logs: Callable[[], str], kind: str, path: str
) -> None:
    secret, pieces = shaped_secrets()[kind]
    STDLIB_PATHS[path](logging.getLogger("some.third.party.library"), secret)
    output = logs()
    assert output.strip()
    for piece in pieces:
        assert piece not in output, f"{kind} leaked through stdlib {path}"


# --- values that only a sensitive key gives away ----------------------------------------------

SENSITIVE_KEYS = [
    "password",
    "PASSWORD",
    "Password",
    "passwd",
    "passphrase",
    "db_password",
    "user.password",
    "secret",
    "client_secret",
    "SECRET_KEY",
    "secrets",
    "token",
    "access_token",
    "refresh_token",
    "authToken",
    "session_token",
    "TOKENS",
    "api_key",
    "API_KEY",
    "apiKey",
    "x-api-key",
    "X-Api-Key",
    "apikey",
    "authorization",
    "Authorization",
    "proxy-authorization",
    "cookie",
    "Set-Cookie",
    "cookies",
    "private_key",
    "privateKey",
    "signing_key",
    "encryption_key",
    "aws_secret_access_key",
    "access_key",
    "credential",
    "credentials",
    "jwt",
    "bearer",
]


@pytest.mark.parametrize("key", SENSITIVE_KEYS)
def test_a_sensitive_key_hides_its_value(logs: Callable[[], str], key: str) -> None:
    value = rand(24) + "!" + rand(8)
    get_logger("t").info("call", **{key: value})
    output = logs()
    assert value not in output
    assert "[REDACTED]" in output


@pytest.mark.parametrize(
    "wrap",
    [
        lambda v: {"nested": {"deeper": {"password": v}}},
        lambda v: [{"token": v}],
        lambda v: ({"api_key": v},),
        lambda v: {"headers": {"Authorization": v}},
        lambda v: {"password": [v, v]},
        lambda v: {"password": {"a": v}},
    ],
    ids=["nested_dict", "list_of_dicts", "tuple_of_dicts", "headers", "list_value", "dict_value"],
)
def test_sensitive_keys_are_found_at_any_depth(logs: Callable[[], str], wrap: Callable[[str], Any]) -> None:
    value = rand(24) + "!" + rand(8)
    get_logger("t").info("call", data=wrap(value))
    assert value not in logs()


def test_secret_str_and_secret_bytes_never_show_their_value(logs: Callable[[], str]) -> None:
    value = rand(30)
    get_logger("t").info("call", wrapped=SecretStr(value), items=[SecretStr(value)], by_key={"x": SecretStr(value)})
    assert value not in logs()


def test_a_password_written_into_text_is_hidden(logs: Callable[[], str]) -> None:
    value = rand(18) + "#" + rand(4)
    get_logger("t").info(f"connecting with password={value} and retry=3")
    output = logs()
    assert value not in output
    assert "retry=3" in output


def test_a_secret_inside_a_repr_with_a_key_value_pair_is_hidden(logs: Callable[[], str]) -> None:
    value = rand(18) + "#" + rand(4)
    obj = type("Conn", (), {"__repr__": lambda self: f"Conn(host='db', password='{value}')"})()
    get_logger("t").info("call", conn=obj)
    assert value not in logs()


def test_context_bound_with_contextvars_is_redacted(logs: Callable[[], str]) -> None:
    value = rand(24) + "!"
    structlog.contextvars.bind_contextvars(api_key=value)
    get_logger("t").info("call")
    assert value not in logs()


# --- no over-redaction -----------------------------------------------------------------------


def test_ordinary_data_is_kept(logs: Callable[[], str]) -> None:
    get_logger("api").info(
        "artifact stored",
        user_id="u-123",
        project_id="3f2b8a52-6f0e-4c1d-9a55-0f7a3c1d2b10",
        tokens_used=5,
        count=3,
        path="/v1/artifacts",
        author="alice",
        passenger="bob",
        keyboard="us",
        cache_key="abc",
        tokenizer="bpe",
        secretary="carol",
        ok=True,
        nothing=None,
    )
    record = lines_of(logs())[0]
    assert record["event"] == "artifact stored"
    for field, expected in {
        "user_id": "u-123",
        "tokens_used": 5,
        "count": 3,
        "author": "alice",
        "passenger": "bob",
        "keyboard": "us",
        "cache_key": "abc",
        "tokenizer": "bpe",
        "secretary": "carol",
        "ok": True,
        "nothing": None,
    }.items():
        assert record[field] == expected, f"{field} was changed"


def test_a_sentence_that_only_mentions_the_words_is_kept(logs: Callable[[], str]) -> None:
    get_logger("t").info("the Authorization header was missing; token expired; password policy updated")
    assert "Authorization header was missing; token expired; password policy updated" in logs()


# --- the shape of the output -----------------------------------------------------------------


def test_output_is_one_json_object_per_line_with_the_standard_fields(logs: Callable[[], str]) -> None:
    log = get_logger("api")
    log.info("one")
    log.warning("two", n=2)
    records = lines_of(logs())
    assert [r["event"] for r in records] == ["one", "two"]
    for record in records:
        assert record["service"] == "test-service"
        assert record["level"] in {"info", "warning"}
        assert record["timestamp"].endswith("Z")


def test_trace_ids_come_from_the_current_span(logs: Callable[[], str]) -> None:
    tracer = TracerProvider().get_tracer("test")
    with tracer.start_as_current_span("work") as span:
        get_logger("t").info("inside")
        context = span.get_span_context()
    get_logger("t").info("outside")
    inside, outside = lines_of(logs())
    assert inside["trace_id"] == format(context.trace_id, "032x")
    assert inside["span_id"] == format(context.span_id, "016x")
    assert "trace_id" not in outside and "span_id" not in outside


def test_standard_library_logs_get_the_same_fields(logs: Callable[[], str]) -> None:
    tracer = TracerProvider().get_tracer("test")
    with tracer.start_as_current_span("work") as span:
        logging.getLogger("lib").warning("from a library")
        trace_id = format(span.get_span_context().trace_id, "032x")
    record = lines_of(logs())[0]
    assert record["event"] == "from a library"
    assert record["service"] == "test-service"
    assert record["level"] == "warning"
    assert record["trace_id"] == trace_id


def test_level_filtering_works() -> None:
    stream = io.StringIO()
    configure_logging("svc", "WARNING", stream)
    try:
        get_logger("t").info("quiet")
        get_logger("t").warning("loud")
        assert [r["event"] for r in lines_of(stream.getvalue())] == ["loud"]
    finally:
        logging.getLogger().handlers.clear()
        structlog.reset_defaults()


def test_configuring_twice_does_not_duplicate_lines() -> None:
    stream = io.StringIO()
    configure_logging("svc", "INFO", stream)
    configure_logging("svc", "INFO", stream)
    try:
        get_logger("t").info("once")
        logging.getLogger("lib").info("also once")
        assert len(lines_of(stream.getvalue())) == 2
    finally:
        logging.getLogger().handlers.clear()
        structlog.reset_defaults()


# --- failure behaviour: never leak, never crash --------------------------------------------------


class Unprintable:
    def __repr__(self) -> str:
        raise RuntimeError("cannot repr")

    __str__ = __repr__


def test_a_value_that_cannot_be_printed_is_replaced_not_fatal(logs: Callable[[], str]) -> None:
    get_logger("t").info("call", odd=Unprintable(), password=Unprintable())
    record = lines_of(logs())[0]
    assert record["event"] == "call"
    assert record["odd"] == "[UNLOGGABLE]"
    assert record["password"] == "[REDACTED]"


def test_hostile_input_never_raises_and_still_logs(logs: Callable[[], str]) -> None:
    deep: dict[str, Any] = {}
    cursor = deep
    for _ in range(2000):
        cursor["x"] = {}
        cursor = cursor["x"]
    cyclic: dict[str, Any] = {}
    cyclic["self"] = cyclic
    log = get_logger("t")
    log.info("deep", data=deep)
    log.info("cyclic", data=cyclic)
    log.info("bytes", data=b"\xff\xfe\x00")
    log.info("odd keys", data={1: "a", (2, 3): "b", None: "c"})
    log.info("huge", data="x" * 1_000_000)
    assert [r["event"] for r in lines_of(logs())] == ["deep", "cyclic", "bytes", "odd keys", "huge"]


def test_deeply_nested_secret_beyond_the_depth_limit_is_not_leaked(logs: Callable[[], str]) -> None:
    value = rand(24) + "!"
    nested: dict[str, Any] = {"password": value}
    for _ in range(500):
        nested = {"level": nested}
    get_logger("t").info("call", data=nested)
    assert value not in logs()
