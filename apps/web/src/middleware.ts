// Middleware for REX web (issues #305 and #307).
//
// 1. CSP: a per-request nonce is minted here (the Next.js CSP guide
//    pattern) because Next.js streams its RSC payload through per-request
//    inline scripts whose content cannot be hashed. Next reads this header
//    and stamps the same nonce on every script it injects; the theme
//    initializer gets the nonce via the layout.
// 2. Workspace protection (first layer): requests to workspace paths
//    without a session cookie are redirected into the OIDC flow with a
//    same-origin returnTo. The authoritative session validation lives in
//    the (workspace) layout — middleware runs in the edge runtime where
//    build-time-inlined environment would expose the sealing secret, so
//    this layer only checks presence, never contents.

import { NextResponse, type NextRequest } from "next/server";

import { NAV_GROUPS } from "@/lib/navigation";
import { SESSION_COOKIE_NAME } from "@/lib/session";

const WORKSPACE_PATHS = NAV_GROUPS.flatMap((group) =>
  group.items.filter((item) => item.status === "live").map((item) => item.path),
);

/**
 * Project-scoped routes (issues #310 and #309): /projects/{id}/upload,
 * /projects/{id}/notes and the directory itself (#419) are deep-linkable and
 * behind the same session boundary. Since the Projects nav item went live
 * (#419), the registry's prefix rule covers every /projects/* path, so the
 * registry alone protects them. The middleware layer only checks cookie
 * presence so the login flow preserves the deep link; the (workspace) layout
 * stays the authoritative session check.
 */
function isWorkspacePath(pathname: string): boolean {
  return WORKSPACE_PATHS.some((path) => pathname === path || pathname.startsWith(`${path}/`));
}

export function middleware(request: NextRequest) {
  const { pathname, search } = request.url ? new URL(request.url) : { pathname: "/", search: "" };

  if (isWorkspacePath(pathname) && !request.cookies.has(SESSION_COOKIE_NAME)) {
    const login = new URL("/api/auth/login", request.url);
    login.searchParams.set("next", pathname);
    return NextResponse.redirect(login);
  }

  // Web Crypto is available in the middleware runtime; Buffer is polyfilled.
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");

  const csp = [
    "default-src 'self'",
    // strict-dynamic: browsers that support it ignore 'self' and hashes and
    // trust only scripts introduced by nonce-carrying scripts — exactly the
    // Next.js bootstrap chain. Older browsers fall back to 'self'.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  // The deep link for the session boundary (issue #341): layouts cannot see
  // their own path, so the middleware notes it and the workspace layout uses
  // it to preserve the address across a session refresh or re-login.
  requestHeaders.set("x-rex-path", `${pathname}${search}`);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  // Everything that renders a page or a route handler, except immutable
  // static assets (they carry no executable inline content).
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
