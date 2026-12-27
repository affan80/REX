// Session refresh (issue #341, ADR-0013): renews an expired session inside
// its bounded window using the provider's refresh_token grant. The browser
// only ever sees redirects; the refresh token travels server-side inside the
// JWE session cookie and is never echoed, logged or persisted anywhere else.
//
// Fail-closed contract:
//   - no secret, no cookie, tampered cookie, window exceeded, non-refreshable
//     session -> fresh login (the middleware/deep-link semantics apply);
//   - a rejected refresh grant -> clear the session cookie, fresh login;
//   - every rejection is a redirect with fixed copy — provider bodies, token
//     material and internals never reach the response or the logs.
//
// The refreshed ID token is validated like a first authentication (JWKS
// signature, issuer, audience, expiry, algorithm allow-list) minus the
// browser nonce binding, which exists only at the original redirect.

import { cookies } from "next/headers";
import { NextResponse } from "next/server";

import { fetchDiscovery, refreshTokens, validateIdToken } from "@/lib/oidc";
import {
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_SECONDS,
  isSafeReturnTo,
  openRefreshableSession,
  sealSession,
  sessionCookieAttributes,
  sessionSecretFromEnv,
} from "@/lib/session";

const DEFAULT_ISSUER = "http://localhost:8080/realms/rex";
const DEFAULT_CLIENT_ID = "rex-web";

function requestIsSecure(request: Request): boolean {
  if (new URL(request.url).protocol === "https:") return true;
  return (request.headers.get("x-forwarded-proto") ?? "").split(",")[0].trim() === "https";
}

/** Same-origin relative paths only; never a route that could recurse. */
function safeNext(value: string | null): string | null {
  if (!value || !isSafeReturnTo(value)) return null;
  if (value.startsWith("/api/auth/")) return null;
  return value;
}

/** Refresh refused: clear the session, fall back to a fresh login attempt. */
function freshLogin(request: Request, secure: boolean, next: string): NextResponse {
  const response = NextResponse.redirect(
    new URL(`/api/auth/login?next=${encodeURIComponent(next)}`, request.url),
  );
  response.cookies.set(SESSION_COOKIE_NAME, "", sessionCookieAttributes(0, secure));
  return response;
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  const next = safeNext(url.searchParams.get("next")) ?? "/overview";

  const secret = sessionSecretFromEnv(process.env.REX_SESSION_SECRET);
  if (!secret) {
    // No sealing secret: nothing can be validated, so nothing may pass.
    return freshLogin(request, new URL(request.url).protocol === "https:", next);
  }

  const sessionCookie = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  const secure = requestIsSecure(request);

  // Everything unreadable — no cookie, tampered, window exceeded,
  // non-refreshable — falls back to a fresh login, never to the workspace.
  const refreshable = sessionCookie ? await openRefreshableSession(sessionCookie, secret) : null;
  if (!refreshable) return freshLogin(request, secure, next);

  const now = Math.floor(Date.now() / 1000);
  const windowEnd = (refreshable.issuedAt ?? refreshable.expiresAt) + SESSION_MAX_AGE_SECONDS;

  // The hard window from first authentication is never extended.
  if (windowEnd <= now) return freshLogin(request, secure, next);

  try {
    const issuer = process.env.REX_OIDC_ISSUER || DEFAULT_ISSUER;
    const clientId = process.env.REX_OIDC_CLIENT_ID || DEFAULT_CLIENT_ID;
    const clientSecret = process.env.REX_OIDC_CLIENT_SECRET || undefined;

    const discovery = await fetchDiscovery(issuer);
    const tokens = await refreshTokens({
      tokenEndpoint: discovery.tokenEndpoint,
      refreshToken: refreshable.refreshToken ?? "",
      clientId,
      ...(clientSecret ? { clientSecret } : {}),
    });
    const claims = await validateIdToken(tokens.idToken, {
      jwks: new URL(discovery.jwksUri),
      issuer,
      audience: clientId,
    });

    const expiresAt = Math.min(claims.exp ?? now + 3600, windowEnd);
    if (expiresAt <= now) return freshLogin(request, secure, next);
    // validateIdToken enforces this too; the narrowing is for the compiler.
    if (typeof claims.sub !== "string") return freshLogin(request, secure, next);

    const response = NextResponse.redirect(new URL(next, request.url));
    response.cookies.set(
      SESSION_COOKIE_NAME,
      // Re-seal preserving the original window anchor: the total lifetime of
      // one authentication stays bounded no matter how often refresh runs.
      await sealSession(
        {
          subject: claims.sub,
          expiresAt,
          ...(tokens.refreshToken ? { refreshToken: tokens.refreshToken } : {}),
          issuedAt: refreshable.issuedAt ?? now,
        },
        secret,
      ),
      sessionCookieAttributes(Math.min(Math.max(expiresAt - now, 60), windowEnd - now), secure),
    );
    return response;
  } catch (error) {
    // Server-side breadcrumb only: a fixed reason, never token material.
    const reason = error instanceof Error && error.name === "OidcError" ? "refresh_denied" : "unavailable";
    console.error(`oidc_refresh_failed reason=${reason}`);
    return freshLogin(request, secure, next);
  }
}

export async function POST() {
  return new Response("Method not allowed", { status: 405, headers: { Allow: "GET" } });
}
