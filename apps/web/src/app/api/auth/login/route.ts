// OIDC login entry (issue #307, ADR-0013): Authorization Code Flow with
// PKCE. Generates state/nonce/verifier, binds them to the request with a
// short-lived HttpOnly attempt cookie, and redirects to the issuer's
// authorization endpoint. Everything fails closed: an unreachable or
// incomplete discovery document, or an unconfigured session secret, never
// starts a half-valid flow.

import { cookies } from "next/headers";
import { NextResponse } from "next/server";

import { buildAuthorizationUrl, fetchDiscovery, newAuthParameters, pkcePair } from "@/lib/oidc";
import {
  ATTEMPT_COOKIE_MAX_AGE_SECONDS,
  ATTEMPT_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  isSafeReturnTo,
  openSession,
  sealAttempt,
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

export async function GET(request: Request) {
  const secret = sessionSecretFromEnv(process.env.REX_SESSION_SECRET);
  if (!secret) {
    // Fail closed: no secret means no session can be sealed or verified.
    return NextResponse.redirect(new URL("/auth/cancelled?reason=unavailable", request.url));
  }

  const issuer = process.env.REX_OIDC_ISSUER || DEFAULT_ISSUER;
  const clientId = process.env.REX_OIDC_CLIENT_ID || DEFAULT_CLIENT_ID;
  const redirectUri = process.env.REX_OIDC_REDIRECT_URI || DEFAULT_REDIRECT_URI;
  const secure = requestIsSecure(request);

  // Already signed in: straight to the workspace instead of a second login.
  const sessionCookie = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  if (sessionCookie && (await openSession(sessionCookie, secret))) {
    return NextResponse.redirect(new URL("/overview", request.url));
  }

  const returnToParam = new URL(request.url).searchParams.get("next");
  const returnTo = returnToParam && isSafeReturnTo(returnToParam) ? returnToParam : "/overview";

  try {
    const discovery = await fetchDiscovery(issuer);
    const { state, nonce } = await newAuthParameters();
    const { verifier, codeChallenge } = await pkcePair();
    const attempt = await sealAttempt(
      { state, nonce, verifier, returnTo, issuedAt: Math.floor(Date.now() / 1000) },
      secret,
    );

    const authorizationUrl = buildAuthorizationUrl({
      authorizationEndpoint: discovery.authorizationEndpoint,
      clientId,
      redirectUri,
      state,
      nonce,
      codeChallenge,
    });

    const response = NextResponse.redirect(authorizationUrl);
    response.cookies.set(
      ATTEMPT_COOKIE_NAME,
      attempt,
      sessionCookieAttributes(ATTEMPT_COOKIE_MAX_AGE_SECONDS, secure),
    );
    return response;
  } catch {
    // The provider is unreachable or misdescribed; never surface internals.
    return NextResponse.redirect(new URL("/auth/cancelled?reason=unavailable", request.url));
  }
}
