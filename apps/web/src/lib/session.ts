// Session cookie helpers for the REX web app (issue #307).
//
// The session is a JWE (dir + A256GCM) sealed with REX_SESSION_SECRET: the
// browser stores an opaque blob it can neither read nor forge, JavaScript
// never sees it (HttpOnly), and every validation failure is a null — fail
// closed. The same envelope carries the short-lived login attempt
// (state/nonce/PKCE verifier) so the callback can bind the response to the
// request that started it.

import { EncryptJWT, jwtDecrypt } from "jose";

export const SESSION_COOKIE_NAME = "rex.session";
export const ATTEMPT_COOKIE_NAME = "rex.auth.attempt";

/** The attempt cookie lives minutes; the session at most 12 hours. */
export const ATTEMPT_COOKIE_MAX_AGE_SECONDS = 600;
export const SESSION_MAX_AGE_SECONDS = 8 * 3600;

export type SessionPayload = {
  subject: string;
  expiresAt: number; // epoch seconds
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

async function seal(payload: Record<string, unknown>, secret: Uint8Array): Promise<string> {
  return new EncryptJWT(payload)
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuedAt()
    .encrypt(secret);
}

export async function sealSession(payload: SessionPayload, secret: Uint8Array): Promise<string> {
  return seal({ sub: payload.subject, exp: payload.expiresAt }, secret);
}

export async function openSession(jwe: string, secret: Uint8Array): Promise<SessionPayload | null> {
  try {
    const { payload } = await jwtDecrypt(jwe, secret, { clockTolerance: 0 });
    if (typeof payload.sub !== "string" || typeof payload.exp !== "number") return null;
    if (payload.exp * 1000 <= Date.now()) return null;
    return { subject: payload.sub, expiresAt: payload.exp };
  } catch {
    return null;
  }
}

export async function sealAttempt(payload: AttemptPayload, secret: Uint8Array): Promise<string> {
  return seal({ ...payload }, secret);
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
