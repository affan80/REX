// Session cookie helpers for the REX web app (issue #307, refresh lifecycle
// issue #341).
//
// The session is a JWE (dir + A256GCM) sealed with REX_SESSION_SECRET: the
// browser stores an opaque blob it can neither read nor forge, JavaScript
// never sees it (HttpOnly), and every validation failure is a null — fail
// closed. The same envelope carries the short-lived login attempt
// (state/nonce/PKCE verifier) so the callback can bind the response to the
// request that started it.
//
// Refresh semantics (issue #341): the provider refresh token lives inside
// the same JWE — it never reaches the browser's JavaScript. The JWE envelope
// lifetime is the hard session window anchored at first authentication, so
// an expired-but-refreshable session can still be decrypted exactly once by
// the dedicated refresh path (openRefreshableSession), while every rendering
// path (openSession) keeps treating an expired session as null. The window
// is never extended: re-seals preserve the original issuedAt, so the total
// lifetime of one authentication stays bounded.

import { EncryptJWT, jwtDecrypt, type JWTPayload } from "jose";

export const SESSION_COOKIE_NAME = "rex.session";
export const ATTEMPT_COOKIE_NAME = "rex.auth.attempt";

/** The attempt cookie lives minutes; the session at most 12 hours. */
export const ATTEMPT_COOKIE_MAX_AGE_SECONDS = 600;
export const SESSION_MAX_AGE_SECONDS = 8 * 3600;

/**
 * A session inside this many seconds of expiry is proactively refreshed on
 * the next workspace page load. It must stay well below the provider's ID
 * token lifetime so a fresh seal never immediately re-triggers a refresh.
 */
export const REFRESH_WINDOW_SECONDS = 60;

export type SessionPayload = {
  subject: string;
  expiresAt: number; // epoch seconds — the authentication expiry
  refreshToken?: string; // provider refresh token; server-side only
  issuedAt?: number; // epoch seconds — first authentication, anchors the window
};

export type AttemptPayload = {
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  issuedAt: number; // epoch seconds
};

/**
 * Decode REX_SESSION_SECRET into >= 32 bytes, or null when missing/short —
 * a missing secret means authentication is unavailable (fail closed).
 */
export function sessionSecretFromEnv(value: string | undefined): Uint8Array | null {
  if (!value) return null;
  let bytes: Uint8Array;
  try {
    const decoded = Buffer.from(value, "base64");
    // A base64-looking value decodes even when it is a passphrase; accept it
    // only if the decoded length is sane, else fall back to UTF-8 bytes.
    bytes = decoded.length >= 32 ? decoded : Buffer.from(value, "utf8");
  } catch {
    bytes = Buffer.from(value, "utf8");
  }
  return bytes.length >= 32 ? new Uint8Array(bytes) : null;
}

/**
 * Seal a payload whose JWE envelope dies exactly at `windowEnd` (epoch
 * seconds). The envelope lifetime is decoupled from the payload so the
 * refresh path can still read an expired-but-in-window session, while
 * nothing — not even the refresh path — can read an envelope past its
 * window.
 */
async function seal(
  payload: Record<string, unknown>,
  windowEnd: number,
  secret: Uint8Array,
): Promise<string> {
  return new EncryptJWT(payload)
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuedAt()
    .setExpirationTime(windowEnd)
    .encrypt(secret);
}

export async function sealSession(payload: SessionPayload, secret: Uint8Array): Promise<string> {
  // The hard window anchors at first authentication (issue #341). Without an
  // issuedAt (legacy shape) the envelope dies with the authentication itself
  // — exactly the pre-refresh behaviour, never longer.
  const windowEnd = (payload.issuedAt ?? payload.expiresAt) + SESSION_MAX_AGE_SECONDS;
  // The authentication expiry rides in a dedicated claim: the standard `exp`
  // belongs to the JWE envelope (the hard window), and setExpirationTime
  // overwrites any same-named payload entry.
  return seal(
    {
      sub: payload.subject,
      rex_ex: payload.expiresAt,
      ...(payload.refreshToken ? { rex_rt: payload.refreshToken } : {}),
      ...(payload.issuedAt ? { rex_ia: payload.issuedAt } : {}),
    },
    windowEnd,
    secret,
  );
}

function sessionFromPayload(payload: Record<string, unknown> | JWTPayload): SessionPayload | null {
  if (typeof payload.sub !== "string") return null;
  // New shape: rex_ex carries the authentication expiry. Legacy cookies only
  // carry `exp` as the authentication expiry — same value in both envelope
  // and payload, so the fallback reproduces the old behaviour exactly.
  const expiresAt = typeof payload.rex_ex === "number" ? payload.rex_ex : typeof payload.exp === "number" ? payload.exp : undefined;
  if (expiresAt === undefined) return null;
  const refreshToken = typeof payload.rex_rt === "string" && payload.rex_rt.length > 0 ? payload.rex_rt : undefined;
  const issuedAt = typeof payload.rex_ia === "number" ? payload.rex_ia : undefined;
  return {
    subject: payload.sub,
    expiresAt,
    ...(refreshToken ? { refreshToken } : {}),
    ...(issuedAt ? { issuedAt } : {}),
  };
}

/** The rendering accessor: an expired session is a null, always. */
export async function openSession(jwe: string, secret: Uint8Array): Promise<SessionPayload | null> {
  try {
    const { payload } = await jwtDecrypt(jwe, secret, { clockTolerance: 0 });
    const session = sessionFromPayload(payload);
    if (!session) return null;
    if (session.expiresAt * 1000 <= Date.now()) return null;
    return session;
  } catch {
    return null;
  }
}

/**
 * The refresh path's accessor (issue #341): an expired session is readable
 * only through this function, only while the JWE envelope is inside its hard
 * window, and only when the provider gave us a refresh token. Everything
 * else — tampered, foreign-secret, window-exceeded, non-refreshable — is a
 * null and the caller falls back to a fresh login.
 */
export async function openRefreshableSession(
  jwe: string,
  secret: Uint8Array,
): Promise<SessionPayload | null> {
  try {
    const { payload } = await jwtDecrypt(jwe, secret, { clockTolerance: 0 });
    const session = sessionFromPayload(payload);
    if (!session || !session.refreshToken) return null;
    return session;
  } catch {
    return null;
  }
}

export async function sealAttempt(payload: AttemptPayload, secret: Uint8Array): Promise<string> {
  // The attempt envelope dies with the attempt's own 10-minute bound.
  return seal({ ...payload }, payload.issuedAt + ATTEMPT_COOKIE_MAX_AGE_SECONDS, secret);
}

export async function openAttempt(jwe: string, secret: Uint8Array): Promise<AttemptPayload | null> {
  try {
    const { payload } = await jwtDecrypt(jwe, secret, { clockTolerance: 0 });
    if (
      typeof payload.state !== "string" ||
      typeof payload.nonce !== "string" ||
      typeof payload.verifier !== "string" ||
      typeof payload.returnTo !== "string" ||
      typeof payload.issuedAt !== "number"
    ) {
      return null;
    }
    if (payload.issuedAt * 1000 + ATTEMPT_COOKIE_MAX_AGE_SECONDS * 1000 <= Date.now()) return null;
    return {
      state: payload.state,
      nonce: payload.nonce,
      verifier: payload.verifier,
      returnTo: payload.returnTo,
      issuedAt: payload.issuedAt,
    };
  } catch {
    return null;
  }
}

/** Cookie attributes for both cookies: HttpOnly, SameSite=Lax, Path=/, bounded. */
export function sessionCookieAttributes(
  maxAgeSeconds: number,
  secure: boolean,
): { httpOnly: true; sameSite: "lax"; path: "/"; maxAge: number; secure: boolean } {
  return { httpOnly: true, sameSite: "lax", path: "/", maxAge: maxAgeSeconds, secure };
}

/**
 * Only same-origin relative paths may be used as a post-login destination.
 * Protocol-relative ("//host"), scheme-relative tricks, backslashes and
 * parent segments are all refused.
 */
export function isSafeReturnTo(value: string): boolean {
  if (!value.startsWith("/")) return false;
  if (value.startsWith("//")) return false;
  if (value.includes("\\")) return false;
  return !value.split("/").includes("..");
}
