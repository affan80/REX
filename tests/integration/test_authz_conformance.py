"""The authz conformance matrix through every real client (issue #93, gate Phase 4).

The gate's criterion: authorization enforced **identically across
API/SDK/CLI/web**. One real API process (the production app plus the dev
token authorizer, ``_authz_conformance_api``) against the real dev stack;
then the same scenario matrix through:

1. the raw API surface (the reference outcome),
2. the Python SDK (``rex_sdk.RexClient``),
3. the TypeScript SDK (``node --test``, ``test/authz-conformance.test.ts``),
4. the Go CLI client (``go test``, ``authz_conformance_test.go``),

and every client's outcome matrix must equal the reference exactly — same
statuses, same error codes, no client-specific bypass. The browser leg: the
same requests again with Origin/Referer/cookie headers set, outcomes
unchanged (the web app gets no special treatment; the browser E2E itself
runs in the web lane).

Identity note: the API's production identity is Keycloak OIDC (#3) and is
not wired into the API yet; the dev token authorizer implements the same
``ProjectAuthorizer`` interface the policy engine will, so what this proves
is the enforcement point and its contract, not the identity scheme.

Needs the dev stack (REX_STACK_TESTS=1): the allow path writes notes through
real PostgreSQL.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import TextIO

import httpx
import pytest
from rex_sdk import RexApiError, RexClient

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(
    os.environ.get("REX_STACK_TESTS") != "1", reason="set REX_STACK_TESTS=1 to start the real dev stack"
)

TOKEN_A = "conf-token-" + secrets.token_hex(12)
TOKEN_B = "conf-token-" + secrets.token_hex(12)
PROJECT_A = "00000000-0000-4000-8000-0000000000a1"
PROJECT_B = "00000000-0000-4000-8000-0000000000b2"

# The reference matrix: scenario -> (status, code). "" means success — the
# exact shape every client must reproduce.
REFERENCE: dict[str, tuple[int, str]] = {
    "create_own_project": (201, ""),
    "read_own_note": (200, ""),
    "list_own_project": (200, ""),
    "read_foreign_note": (403, "forbidden"),
    "read_foreign_note_id_via_own_scope": (404, "not_found"),
    "list_foreign_project": (403, "forbidden"),
    "create_foreign_project": (403, "forbidden"),
    "list_no_token": (401, "unauthorized"),
    "list_unknown_token": (401, "unauthorized"),
    "browser_list_foreign_project": (403, "forbidden"),
}


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http(method: str, url: str, *, body: dict | None = None, headers: dict[str, str] | None = None) -> dict:
    merged = dict(headers or {})
    if body is not None:
        merged["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None, method=method, headers=merged
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = response.read()
            status = response.status
    except urllib.error.HTTPError as error:
        payload = error.read()
        status = error.code
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except ValueError:
        parsed = {}
    return {"status": status, "body": parsed}


class ConformanceStack:
    """The compose subset (postgres) plus the real API process under test."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.port = free_port()
        self.env = {
            **os.environ,
            "COMPOSE_PROJECT_NAME": f"rex-conf-{secrets.token_hex(4)}",
            "REX_POSTGRES_PORT": str(free_port()),
        }
        self.api_log_path = self.root / "api.log"
        self.process: subprocess.Popen | None = None
        self.api_log_handle: TextIO | None = None

    def script(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(REPO / "scripts" / "dev_stack.py"), *args, "--root", str(self.root)],
            capture_output=True,
            text=True,
            env=self.env,
            check=False,
        )

    def credentials(self) -> dict[str, str]:
        return {
            line.split("=", 1)[0].strip(): line.split("=", 1)[1].strip()
            for line in (self.root / ".env").read_text(encoding="utf-8").splitlines()
            if "=" in line
        }

    def start_api(self, creds: dict[str, str]) -> None:
        env = {
            **self.env,
            "REX_ENVIRONMENT": "dev",
            "REX_POSTGRES_HOST": "127.0.0.1",
            "REX_POSTGRES_PORT": self.env["REX_POSTGRES_PORT"],
            "REX_POSTGRES_USER": creds["REX_POSTGRES_USER"],
            "REX_POSTGRES_PASSWORD": creds["REX_POSTGRES_PASSWORD"],
            "REX_POSTGRES_DB": creds["REX_POSTGRES_DB"],
            "REX_CONF_TOKENS": json.dumps({TOKEN_A: PROJECT_A, TOKEN_B: PROJECT_B}),
        }
        self.api_log_handle = self.api_log_path.open("w", encoding="utf-8")
        self.process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "--factory",
                "_authz_conformance_api:create",
                "--app-dir",
                str(REPO / "tests" / "integration"),
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
            ],
            cwd=REPO,
            env=env,
            stdout=self.api_log_handle,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                if http("GET", f"http://127.0.0.1:{self.port}/healthz")["status"] == 200:
                    return
            except OSError:
                time.sleep(0.5)
        raise RuntimeError(f"the API process did not become healthy:\n{self.api_log()}")

    def api_log(self) -> str:
        return self.api_log_path.read_text(encoding="utf-8", errors="replace")[-4000:]

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=15)
        if self.api_log_handle is not None:
            self.api_log_handle.close()


@pytest.fixture(scope="module")
def stack_ref(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ConformanceStack]:
    root = tmp_path_factory.mktemp("conformance")
    shutil.copytree(REPO / "infrastructure" / "compose", root / "infrastructure" / "compose")
    stack = ConformanceStack(root)
    started = stack.script("up", "--services", "postgres")
    assert started.returncode == 0, started.stdout + started.stderr
    try:
        creds = stack.credentials()
        migrated = subprocess.run(
            [sys.executable, "-m", "rex_migrations", "up", "--context", "api"],
            cwd=REPO,
            env={
                **stack.env,
                "REX_POSTGRES_HOST": "127.0.0.1",
                "REX_POSTGRES_PORT": stack.env["REX_POSTGRES_PORT"],
                "REX_POSTGRES_USER": creds["REX_POSTGRES_USER"],
                "REX_POSTGRES_PASSWORD": creds["REX_POSTGRES_PASSWORD"],
                "REX_POSTGRES_DB": creds["REX_POSTGRES_DB"],
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert migrated.returncode == 0, migrated.stdout + migrated.stderr
        stack.start_api(creds)
        yield stack
    finally:
        stack.stop()
        stack.script("down", "--volumes")


@pytest.fixture(scope="module")
def api_url(stack_ref: ConformanceStack) -> str:
    return f"http://127.0.0.1:{stack_ref.port}"


def matrix_env(api_url: str) -> dict[str, str]:
    return {
        "REX_CONF_URL": api_url,
        "REX_CONF_TOKEN_A": TOKEN_A,
        "REX_CONF_TOKEN_B": TOKEN_B,
        "REX_CONF_PROJECT_A": PROJECT_A,
        "REX_CONF_PROJECT_B": PROJECT_B,
    }


# --- leg 1: the raw API surface (the reference outcome) -----------------------


def raw_matrix(api_url: str) -> dict[str, tuple[int, str]]:
    browser = {"Origin": "http://localhost:3000", "Referer": "http://localhost:3000/projects", "Cookie": "session=x"}

    def outcome(method: str, path: str, *, token: str | None = TOKEN_A, headers: dict | None = None) -> tuple[int, str]:
        merged = dict(headers or {})
        if token is not None:
            merged["Authorization"] = f"Bearer {token}"
        result = http(method, f"{api_url}{path}", body={"body": "conformance"}, headers=merged)
        return result["status"], result["body"].get("code", "")

    created = outcome("POST", f"/v1/projects/{PROJECT_A}/notes")
    assert created == (201, ""), f"the reference allow path must succeed: {created}"
    note_id = http("GET", f"{api_url}/v1/projects/{PROJECT_A}/notes", headers={"Authorization": f"Bearer {TOKEN_A}"})
    note = note_id["body"]["items"][0]["id"]
    # a note that lives in the OTHER project, for the RLS leg: token B creates
    # it in its own project; token A then tries to read that id through its own
    # project's path — row-level security hides it (404, not a leak)
    foreign_created = outcome("POST", f"/v1/projects/{PROJECT_B}/notes", token=TOKEN_B)
    assert foreign_created == (201, ""), f"the foreign allow path must succeed: {foreign_created}"
    foreign_list = http(
        "GET", f"{api_url}/v1/projects/{PROJECT_B}/notes", headers={"Authorization": f"Bearer {TOKEN_B}"}
    )
    foreign_note = foreign_list["body"]["items"][0]["id"]
    return {
        "create_own_project": created,
        "read_own_note": outcome("GET", f"/v1/projects/{PROJECT_A}/notes/{note}"),
        "list_own_project": outcome("GET", f"/v1/projects/{PROJECT_A}/notes"),
        "read_foreign_note": outcome("GET", f"/v1/projects/{PROJECT_A}/notes/{note}", token=TOKEN_B),
        "read_foreign_note_id_via_own_scope": outcome("GET", f"/v1/projects/{PROJECT_A}/notes/{foreign_note}"),
        "list_foreign_project": outcome("GET", f"/v1/projects/{PROJECT_B}/notes"),
        "create_foreign_project": outcome("POST", f"/v1/projects/{PROJECT_B}/notes"),
        "list_no_token": outcome("GET", f"/v1/projects/{PROJECT_A}/notes", token=None),
        "list_unknown_token": outcome("GET", f"/v1/projects/{PROJECT_A}/notes", token="not-a-real-token"),
        "browser_list_foreign_project": outcome("GET", f"/v1/projects/{PROJECT_B}/notes", headers=browser),
    }


def test_the_reference_matrix_holds_on_the_raw_api(api_url: str) -> None:
    assert raw_matrix(api_url) == REFERENCE


# --- leg 2: the Python SDK ----------------------------------------------------


def sdk_matrix(api_url: str) -> dict[str, tuple[int, str]]:
    """The same matrix through rex_sdk.RexClient — the SDK must map every
    outcome to exactly what the raw API produced."""
    outcomes: dict[str, tuple[int, str]] = {}

    def client_for(token: str | None) -> RexClient:
        return RexClient(
            api_url,
            authenticate=(lambda bound=token: {"Authorization": f"Bearer {bound}"}) if token else None,
        )

    def expect(name: str, wanted: tuple[int, str], operation) -> None:
        try:
            operation()
            outcomes[name] = (wanted[0], "") if wanted[1] == "" else (500, "unexpected-success")
        except RexApiError as error:
            outcomes[name] = (error.status, error.code)

    # the allow path, asserted for real: create, read back, list
    expect("create_own_project", (201, ""), lambda: client_for(TOKEN_A).notes_create(PROJECT_A, "sdk-conformance"))
    note_id = client_for(TOKEN_A).notes_list(PROJECT_A).items[0].id
    expect(
        "read_own_note",
        (200, ""),
        lambda: _assert_equal(client_for(TOKEN_A).notes_read(PROJECT_A, note_id).id, note_id),
    )
    expect(
        "list_own_project",
        (200, ""),
        lambda: _assert_contains(client_for(TOKEN_A).notes_list(PROJECT_A).items, note_id),
    )
    # the deny matrix, exactly as the raw API produces it
    expect("read_foreign_note", (403, "forbidden"), lambda: client_for(TOKEN_B).notes_read(PROJECT_A, note_id))
    # the RLS leg: a note id that lives in the other project, read through
    # this token's own project path, is hidden (404, not a leak)
    foreign_note_id = client_for(TOKEN_B).notes_create(PROJECT_B, "sdk-conformance-foreign").id
    expect(
        "read_foreign_note_id_via_own_scope",
        (404, "not_found"),
        lambda: client_for(TOKEN_A).notes_read(PROJECT_A, foreign_note_id),
    )
    expect("list_foreign_project", (403, "forbidden"), lambda: client_for(TOKEN_A).notes_list(PROJECT_B))
    expect("create_foreign_project", (403, "forbidden"), lambda: client_for(TOKEN_A).notes_create(PROJECT_B, "x"))
    expect("list_no_token", (401, "unauthorized"), lambda: client_for(None).notes_list(PROJECT_A))
    expect("list_unknown_token", (401, "unauthorized"), lambda: client_for("not-a-real-token").notes_list(PROJECT_A))
    # the browser leg: Origin/Referer/cookies are not credentials
    browser_client = RexClient(
        api_url,
        authenticate=lambda: {
            "Authorization": f"Bearer {TOKEN_B}",
            "Origin": "http://localhost:3000",
            "Referer": "http://localhost:3000/projects",
            "Cookie": "session=forged-value",
        },
    )
    expect("browser_list_foreign_project", (403, "forbidden"), lambda: browser_client.notes_list(PROJECT_A))
    return outcomes


def _assert_equal(actual: object, expected: object) -> None:
    assert actual == expected


def _assert_contains(items: object, note_id: str) -> None:
    assert any(item.id == note_id for item in items)  # type: ignore[attr-defined]


def test_the_python_sdk_matches_the_reference(api_url: str) -> None:
    assert sdk_matrix(api_url) == REFERENCE


# --- legs 3 and 4: the TypeScript SDK and the Go CLI client -------------------


def run_node_suite(api_url: str, stack_ref: ConformanceStack) -> None:
    result = subprocess.run(
        ["node", "--test", "test/authz-conformance.test.ts"],
        cwd=REPO / "packages" / "typescript-sdk",
        env={**os.environ, **matrix_env(api_url)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"the TypeScript SDK matrix diverged:\n{result.stdout}\n{result.stderr}\nAPI LOG:\n{stack_ref.api_log()}"
    )


def run_go_suite(api_url: str, stack_ref: ConformanceStack) -> None:
    go = shutil.which("go")
    assert go, "go is not installed; the Python quality gate installs it via the setup action"
    result = subprocess.run(
        [go, "test", "./internal/client", "-run", "TestAuthzConformance", "-count=1"],
        cwd=REPO / "packages" / "cli",
        env={
            **os.environ,
            **matrix_env(api_url),
            "GOTOOLCHAIN": "local",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"the Go CLI matrix diverged:\n{result.stdout}\n{result.stderr}\nAPI LOG:\n{stack_ref.api_log()}"
    )


def test_every_client_sees_the_same_enforcement(stack_ref: ConformanceStack) -> None:
    """The gate: one API, one matrix, four clients, identical outcomes."""
    api_url = f"http://127.0.0.1:{stack_ref.port}"
    reference = raw_matrix(api_url)
    assert reference == REFERENCE
    sdk = sdk_matrix(api_url)
    assert sdk == reference, f"the Python SDK diverged: {sdk} != {reference}"
    run_node_suite(api_url, stack_ref)
    run_go_suite(api_url, stack_ref)


# --- the web leg: same enforcement for browser-originated requests ------------


def test_the_web_app_gets_no_special_treatment(api_url: str) -> None:
    """The web app is one more HTTP client: Origin/Referer/cookie headers are
    not credentials, and its requests flow through the same authorizer. The
    browser E2E itself (redirect shape, home page) runs in the web lane."""
    with httpx.Client(base_url=api_url, timeout=30) as client:
        browser = {
            "Authorization": f"Bearer {TOKEN_B}",
            "Origin": "http://localhost:3000",
            "Referer": "http://localhost:3000/projects",
            "Cookie": "session=forged-value",
        }
        response = client.get(f"/v1/projects/{PROJECT_A}/notes", headers=browser)
        assert (response.status_code, response.json()["code"]) == (403, "forbidden")
        anonymous = client.get(f"/v1/projects/{PROJECT_A}/notes", headers={"Origin": browser["Origin"]})
        assert (anonymous.status_code, anonymous.json()["code"]) == (401, "unauthorized")
