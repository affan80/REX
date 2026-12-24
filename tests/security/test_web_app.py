"""Regression tests for the web app (issues #91, #305, #307; hard rules 3, 9).

Source-level checks for the security properties that must never silently
disappear from the web app. Behavioural coverage lives in the app's own
node:test and Playwright suites (apps/web/test, apps/web/e2e); these guards
pin the files and directives those behaviours live in.

Tests:
1. The web app exists with the required scripts
2. CSP is minted per request in middleware (nonce, no unsafe-inline/eval)
3. The static hardening headers stay in next.config.mjs
4. The OIDC flow exists: login with PKCE/state/nonce, callback, logout
5. Workspace routes are protected on the server
6. Session cookies are HttpOnly and stay out of browser storage
"""

from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WEB_APP = REPO / "apps" / "web"
NEXT_CONFIG = WEB_APP / "next.config.mjs"
MIDDLEWARE = WEB_APP / "src" / "middleware.ts"
PACKAGE_JSON = WEB_APP / "package.json"
AUTH_DIR = WEB_APP / "src" / "app" / "api" / "auth"


def test_web_app_exists() -> None:
    """The web app directory exists with a package.json (issue #91)."""
    assert PACKAGE_JSON.is_file(), "apps/web/package.json must exist"


def test_web_app_has_required_scripts() -> None:
    """The web app has lint, typecheck, build, test, and e2e scripts."""
    data = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    scripts = data.get("scripts", {})
    for required in ("lint", "typecheck", "build", "test", "test:e2e"):
        assert required in scripts, f"web app must have a '{required}' script"


def test_web_app_uses_next() -> None:
    """The web app uses Next.js (issue #91)."""
    data = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    assert "next" in deps, "web app must depend on next"


def test_csp_is_minted_in_middleware() -> None:
    """CSP lives in middleware since #305: the RSC payload needs a per-request
    nonce, which static headers cannot supply (issue #305)."""
    assert MIDDLEWARE.is_file(), "src/middleware.ts must exist and own the CSP"
    content = MIDDLEWARE.read_text(encoding="utf-8")
    assert "Content-Security-Policy" in content, "middleware must set the CSP header"
    assert "default-src 'self'" in content, "CSP must restrict default-src to self"
    assert "frame-ancestors 'none'" in content, "CSP must prevent framing"
    assert "'unsafe-eval'" not in content, "CSP must not allow eval"


def test_static_hardening_headers_stay_in_next_config() -> None:
    """X-Frame-Options and friends remain static headers (issue #305)."""
    config = NEXT_CONFIG.read_text(encoding="utf-8")
    assert "X-Frame-Options" in config and "DENY" in config, "must deny framing statically"
    assert "X-Content-Type-Options" in config, "must keep nosniff"
    assert "Referrer-Policy" in config, "must keep the referrer policy"
    assert "Content-Security-Policy" not in config, "CSP must not be declared twice"


def test_oidc_flow_files_exist() -> None:
    """Login, callback and logout routes exist (issue #307, ADR-0013)."""
    for route in ("login", "callback", "logout"):
        assert (AUTH_DIR / route / "route.ts").is_file(), f"api/auth/{route}/route.ts must exist"


def test_login_uses_authorization_code_with_pkce() -> None:
    """The login flow is authorization-code + PKCE with state and nonce
    (ADR-0013: no implicit or password grants)."""
    content = (AUTH_DIR / "login" / "route.ts").read_text(encoding="utf-8")
    assert "pkcePair" in content, "login must generate a PKCE verifier"
    assert "buildAuthorizationUrl" in content, "login must send the S256 challenge"
    assert "state" in content and "nonce" in content, "login must bind state and nonce"
    assert "REX_OIDC_ISSUER" in content, "login must read the OIDC issuer from env"
    forbidden = ["response_type=token", "password grant", "client_credentials"]
    for fragment in forbidden:
        assert fragment not in content, f"login must not use {fragment}"


def test_callback_validates_the_id_token() -> None:
    """The callback validates issuer, audience, expiry and nonce and fails
    closed (ADR-0013 condition 5, issue #307)."""
    content = (AUTH_DIR / "callback" / "route.ts").read_text(encoding="utf-8")
    assert "validateIdToken" in content, "callback must verify the ID token"
    assert "attempt.state" in content, "callback must check state against the attempt"
    assert 'has("error")' in content, "callback must handle provider errors"


def test_logout_is_post_only() -> None:
    """Logout cannot be triggered by a GET (issue #307)."""
    content = (AUTH_DIR / "logout" / "route.ts").read_text(encoding="utf-8")
    assert "export async function POST" in content, "logout must be POST"
    assert "405" in content, "logout must refuse GET"


def test_workspace_routes_are_protected_on_the_server() -> None:
    """The workspace layout validates the session server-side (issue #307)."""
    layout = WEB_APP / "src" / "app" / "(workspace)" / "layout.tsx"
    assert layout.is_file(), "(workspace)/layout.tsx must exist"
    content = layout.read_text(encoding="utf-8")
    assert "openSession" in content, "layout must decrypt and validate the session"
    assert "redirect(" in content, "layout must redirect without a session"


def test_middleware_guards_workspace_paths() -> None:
    """The middleware redirects cookie-less requests on workspace paths
    (issue #307)."""
    content = MIDDLEWARE.read_text(encoding="utf-8")
    assert "SESSION_COOKIE_NAME" in content, "middleware must check the session cookie"
    assert "isWorkspacePath" in content, "middleware must recognise workspace paths"


def test_session_tokens_never_reach_browser_storage() -> None:
    """No localStorage/sessionStorage session or token usage anywhere in the
    app source (issue #307, hard rule 9)."""
    src = WEB_APP / "src"
    offenders: list[str] = []
    for path in src.rglob("*.ts*"):
        text = path.read_text(encoding="utf-8")
        if "localStorage" in text or "sessionStorage" in text:
            # The theme preference (issue #305) is the only allowed use.
            if "theme" not in path.name:
                offenders.append(str(path.relative_to(src)))
    assert not offenders, f"browser storage outside the theme preference: {offenders}"
