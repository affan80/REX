// OIDC callback (issue #307, refresh lifecycle issue #341, ADR-0013): binds
// the IdP response to the login attempt (state cookie), handles cancellation,
// exchanges the code with the PKCE verifier, validates the ID token
// (signature/iss/aud/exp/nonce, algorithms allow-listed), and seals the
// session — including the provider refresh token (issue #341) — into an
// HttpOnly cookie. Every rejection is a safe redirect with fixed copy —
// provider bodies, token material and internals are never echoed, logged or
// persisted.

import { cookies } from "next/headers";
import { NextResponse } from "next/server";

import { exchangeCode, fetchDiscovery, OidcError, validateIdToken } from "@/lib/oidc";
import {
  ATTEMPT_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_SECONDS,
  isSafeReturnTo,
  openAttempt,
  sealSession,
  sessionCookieAttributes,
  sessionSecretFromEnv,
} from "@/lib/session";

const DEFAULT_ISSUER = "http://localhost:8080/realms/rex";
const DEFAULT_CLIENT_ID = "rex-web";
const DEFAULT_REDIRECT_URI = "http://localhost:3000/api/auth/callback";

function requestIsSecure(request: Request): boolean {
  if (new URL(request.url).protocol === "https:") return true;
  return (request.headers.get("x-forwarded-proto") ?? "").split(",")[0].trim() === "https";
}

/** Fixed-copy rejection: never echoes provider bodies or internals. */
function cancelled(request: Request, reason: string) {
  return NextResponse.redirect(new URL(`/auth/cancelled?reason=${reason}`, request.url));
}

export async function GET(request: Request) {
  const secret = sessionSecretFromEnv(process.env.REX_SESSION_SECRET);
  if (!secret) return cancelled(request, "unavailable");

  const url = new URL(request.url);
  const secure = requestIsSecure(request);

  // Login cancellation / provider refusal: a fixed enum reason, never the
  // provider's raw error or description.
  if (url.searchParams.has("error")) return cancelled(request, "denied");

  const attemptCookie = (await cookies()).get(ATTEMPT_COOKIE_NAME)?.value;
  if (!attemptCookie) return cancelled(request, "expired");
  const attempt = await openAttempt(attemptCookie, secret);
  if (!attempt) return cancelled(request, "expired");

  // The state binds the browser response to the attempt this server started.
  const state = url.searchParams.get("state");
  if (!state || state !== attempt.state) return cancelled(request, "state");

  const code = url.searchParams.get("code");
  if (!code) return cancelled(request, "denied");

  try {
    const issuer = process.env.REX_OIDC_ISSUER || DEFAULT_ISSUER;
    const clientId = process.env.REX_OIDC_CLIENT_ID || DEFAULT_CLIENT_ID;
    const redirectUri = process.env.REX_OIDC_REDIRECT_URI || DEFAULT_REDIRECT_URI;
    const clientSecret = process.env.REX_OIDC_CLIENT_SECRET || undefined;

    const discovery = await fetchDiscovery(issuer);
    const tokens = await exchangeCode({
      tokenEndpoint: discovery.tokenEndpoint,
      code,
      verifier: attempt.verifier,
      redirectUri,
      clientId,
      ...(clientSecret ? { clientSecret } : {}),
    });
    const claims = await validateIdToken(tokens.idToken, {
      jwks: new URL(discovery.jwksUri),
      issuer,
      audience: clientId,
      nonce: attempt.nonce,
    });

    const now = Math.floor(Date.now() / 1000);
    const expiresAt = Math.min(claims.exp ?? now + 3600, now + SESSION_MAX_AGE_SECONDS);
    if (expiresAt <= now) return cancelled(request, "expired");
    // validateIdToken enforces this too; the narrowing is for the compiler.
    if (typeof claims.sub !== "string") return cancelled(request, "invalid");

    // issuedAt anchors the hard session window: refresh (issue #341) may
    // renew the authentication inside it but never extend beyond it.
    const session = await sealSession(
      {
        subject: claims.sub,
        expiresAt,
        ...(tokens.refreshToken ? { refreshToken: tokens.refreshToken } : {}),
        issuedAt: now,
      },
      secret,
    );
    const returnTo = isSafeReturnTo(attempt.returnTo) ? attempt.returnTo : "/overview";

    const response = NextResponse.redirect(new URL(returnTo, request.url));
    response.cookies.set(
      SESSION_COOKIE_NAME,
      session,
      sessionCookieAttributes(Math.max(expiresAt - now, 60), secure),
    );
    response.cookies.set(ATTEMPT_COOKIE_NAME, "", sessionCookieAttributes(0, secure));
    return response;
  } catch (error) {
    // Server-side breadcrumb only: reason string, never token material.
    const reason = error instanceof OidcError ? "invalid" : "unavailable";
    console.error(`oidc_callback_failed reason=${reason}`);
    return cancelled(request, reason);
  }
}
