"""Regression tests for the web app (issue #91, hard rules 3, 9).

Tests:
1. CSP headers are configured in next.config.mjs
2. OIDC login redirect exists
3. The web app has the required scripts (lint, typecheck, build, test)
"""

from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WEB_APP = REPO / "apps" / "web"
NEXT_CONFIG = WEB_APP / "next.config.mjs"
PACKAGE_JSON = WEB_APP / "package.json"


def test_web_app_exists() -> None:
    """The web app directory exists with a package.json (issue #91)."""
    assert PACKAGE_JSON.is_file(), "apps/web/package.json must exist"


def test_web_app_has_required_scripts() -> None:
    """The web app has lint, typecheck, build, and test scripts (issue #91)."""
    data = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    scripts = data.get("scripts", {})
    for required in ("lint", "typecheck", "build", "test"):
        assert required in scripts, f"web app must have a '{required}' script"


def test_web_app_uses_next() -> None:
    """The web app uses Next.js (issue #91)."""
    data = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    assert "next" in deps, "web app must depend on next"


def test_csp_headers_are_configured() -> None:
    """CSP headers are configured in next.config.mjs (issue #91 acceptance criterion)."""
    config = NEXT_CONFIG.read_text(encoding="utf-8")
    assert "Content-Security-Policy" in config, "CSP headers must be configured"
    assert "default-src 'self'" in config, "CSP must restrict default-src to self"
    assert "frame-ancestors 'none'" in config, "CSP must prevent framing"


def test_oidc_login_redirect_exists() -> None:
    """OIDC login redirect exists (issue #91, ADR-0013)."""
    login_route = WEB_APP / "src" / "app" / "api" / "auth" / "login" / "route.ts"
    assert login_route.is_file(), "OIDC login route must exist"
    content = login_route.read_text(encoding="utf-8")
    assert "openid-connect" in content, "login route must redirect to OIDC provider"
    assert "REX_OIDC_ISSUER" in content, "login route must read OIDC issuer from env"
