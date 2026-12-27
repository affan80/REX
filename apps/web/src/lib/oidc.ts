// OIDC Authorization Code + PKCE primitives for the REX web app
// (issue #307, refresh lifecycle issue #341, ADR-0013). Server-side only:
// nothing here ever reaches browser JavaScript. Every failure is fail-closed
// and typed (OidcError); error messages never carry token material or
// provider internals.

import { createHash, randomBytes } from "node:crypto";
import {
  createLocalJWKSet,
  createRemoteJWKSet,
  jwtVerify,
  type JSONWebKeySet,
  type JWTPayload,
} from "jose";

export class OidcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OidcError";
  }
}

const DISCOVERY_TIMEOUT_MS = 5_000;
const DISCOVERY_PATH = "/.well-known/openid-configuration";

/** The algorithms ADR-0013 allows; anything else (none, HS*) fails closed. */
const ALLOWED_ALGORITHMS = ["RS256", "ES256", "EdDSA"] as const;

export type Discovery = {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
};

function base64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

/** PKCE S256 pair per RFC 7636: 32 random bytes -> 43-char verifier. */
export async function pkcePair(): Promise<{ verifier: string; codeChallenge: string }> {
  const verifier = base64url(randomBytes(32));
  const codeChallenge = base64url(createHash("sha256").update(verifier).digest());
  return { verifier, codeChallenge };
}

/** Fresh, unpredictable state and nonce for one authorization attempt. */
export async function newAuthParameters(): Promise<{ state: string; nonce: string }> {
  return { state: base64url(randomBytes(24)), nonce: base64url(randomBytes(24)) };
}

export function buildAuthorizationUrl(input: {
  authorizationEndpoint: string;
  clientId: string;
  redirectUri: string;
  state: string;
  nonce: string;
  codeChallenge: string;
}): string {
  const url = new URL(input.authorizationEndpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", input.clientId);
  url.searchParams.set("redirect_uri", input.redirectUri);
  url.searchParams.set("scope", "openid");
  url.searchParams.set("state", input.state);
  url.searchParams.set("nonce", input.nonce);
  url.searchParams.set("code_challenge", input.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

/** Read the authorization/token/JWKS endpoints from the issuer. Fails closed. */
export async function fetchDiscovery(
  issuer: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Discovery> {
  const endpoint = `${issuer.replace(/\/$/, "")}${DISCOVERY_PATH}`;
  let response: Response;
  try {
    response = await fetchImpl(endpoint, { signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS) });
  } catch {
    throw new OidcError("identity provider discovery failed");
  }
  if (!response.ok) throw new OidcError("identity provider discovery failed");
  let document: Record<string, unknown>;
  try {
    document = (await response.json()) as Record<string, unknown>;
  } catch {
    throw new OidcError("identity provider discovery document is not valid JSON");
  }
  const authorizationEndpoint = document.authorization_endpoint;
  const tokenEndpoint = document.token_endpoint;
  const jwksUri = document.jwks_uri;
  if (typeof authorizationEndpoint !== "string" || typeof tokenEndpoint !== "string" || typeof jwksUri !== "string") {
    throw new OidcError("identity provider discovery document is incomplete");
  }
  return { authorizationEndpoint, tokenEndpoint, jwksUri };
}

/** Exchange the authorization code (PKCE verifier) for tokens. */
export async function exchangeCode(input: {
  tokenEndpoint: string;
  code: string;
  verifier: string;
  redirectUri: string;
  clientId: string;
  clientSecret?: string;
  fetchImpl?: typeof fetch;
}): Promise<{ idToken: string; accessToken?: string; refreshToken?: string }> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: input.code,
    redirect_uri: input.redirectUri,
    client_id: input.clientId,
    code_verifier: input.verifier,
  });
  if (input.clientSecret) body.set("client_secret", input.clientSecret);
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(input.tokenEndpoint, {
      method: "POST",
      body,
      signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
    });
  } catch {
    throw new OidcError("token endpoint unreachable");
  }
  if (!response.ok) {
    // Deliberately not echoing the body: it may carry secrets or internals.
    throw new OidcError("token exchange failed");
  }
  let document: Record<string, unknown>;
  try {
    document = (await response.json()) as Record<string, unknown>;
  } catch {
    throw new OidcError("token endpoint response is not valid JSON");
  }
  const idToken = document.id_token;
  const accessToken = document.access_token;
  const refreshToken = document.refresh_token;
  if (typeof idToken !== "string") throw new OidcError("token endpoint returned no ID token");
  return {
    idToken,
    ...(typeof accessToken === "string" ? { accessToken } : {}),
    ...(typeof refreshToken === "string" && refreshToken.length > 0 ? { refreshToken } : {}),
  };
}

/**
 * Renew an expired session with the refresh_token grant (issue #341).
 * The refresh token travels server-side only; a rejected or missing token is
 * a typed failure and the caller falls back to a fresh login. The refreshed
 * ID token is validated by the caller like any first-authentication token,
 * minus the browser nonce binding.
 */
export async function refreshTokens(input: {
  tokenEndpoint: string;
  refreshToken: string;
  clientId: string;
  clientSecret?: string;
  fetchImpl?: typeof fetch;
}): Promise<{ idToken: string; accessToken?: string; refreshToken?: string }> {
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: input.refreshToken,
    client_id: input.clientId,
  });
  if (input.clientSecret) body.set("client_secret", input.clientSecret);
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(input.tokenEndpoint, {
      method: "POST",
      body,
      signal: AbortSignal.timeout(DISCOVERY_TIMEOUT_MS),
    });
  } catch {
    throw new OidcError("token endpoint unreachable");
  }
  if (!response.ok) {
    // Deliberately not echoing the body: it may carry secrets or internals.
    throw new OidcError("refresh grant failed");
  }
  let document: Record<string, unknown>;
  try {
    document = (await response.json()) as Record<string, unknown>;
  } catch {
    throw new OidcError("token endpoint response is not valid JSON");
  }
  const idToken = document.id_token;
  const accessToken = document.access_token;
  const refreshToken = document.refresh_token;
  if (typeof idToken !== "string") throw new OidcError("refresh response returned no ID token");
  return {
    idToken,
    ...(typeof accessToken === "string" ? { accessToken } : {}),
    ...(typeof refreshToken === "string" && refreshToken.length > 0 ? { refreshToken } : {}),
  };
}

/**
 * Validate the ID token: signature (JWKS), iss, aud, exp, algorithms, and —
 * for the first authentication only — the browser nonce binding. The refresh
 * path (issue #341) re-issues ID tokens without a new nonce, so `nonce` is
 * optional and skipped when absent; every other check still applies.
 */
export async function validateIdToken(
  token: string,
  input: {
    jwks: JSONWebKeySet | URL;
    issuer: string;
    audience: string;
    nonce?: string;
  },
): Promise<JWTPayload> {
  const keyStore =
    input.jwks instanceof URL ? createRemoteJWKSet(input.jwks) : createLocalJWKSet(input.jwks);
  let claims: JWTPayload;
  try {
    const result = await jwtVerify(token, keyStore, {
      issuer: input.issuer,
      audience: input.audience,
      algorithms: [...ALLOWED_ALGORITHMS],
      clockTolerance: 60,
    });
    claims = result.payload;
  } catch {
    throw new OidcError("ID token verification failed");
  }
  if (typeof claims.exp !== "number") throw new OidcError("ID token has no expiry");
  if (input.nonce !== undefined && claims.nonce !== input.nonce) {
    throw new OidcError("ID token nonce does not match the attempt");
  }
  if (typeof claims.sub !== "string") throw new OidcError("ID token has no subject");
  return claims;
}
