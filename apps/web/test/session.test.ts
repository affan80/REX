// Session guard (issue #307). The session cookie is a JWE sealed with the
// server-side secret: opaque to the browser, unreadable by any script, and
// rejected when tampered with or expired. Nothing but the cookie name and
// attributes ever reaches the client.
import { describe, it } from "node:test";
import { strictEqual } from "node:assert";

import {
  ATTEMPT_COOKIE_MAX_AGE_SECONDS,
  ATTEMPT_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_SECONDS,
  isSafeReturnTo,
  openSession,
  sealSession,
  sessionCookieAttributes,
  type SessionPayload,
} from "../src/lib/session.ts";

const SECRET = new Uint8Array(32).fill(7);

const PAYLOAD: SessionPayload = {
  subject: "user-1",
  expiresAt: Math.floor(Date.now() / 1000) + 3600,
};

describe("session cookie (issue #307)", () => {
  it("roundtrips a sealed session", async () => {
    const jwe = await sealSession(PAYLOAD, SECRET);
    const opened = await openSession(jwe, SECRET);
    strictEqual(opened?.subject, "user-1");
    strictEqual(opened?.expiresAt, PAYLOAD.expiresAt);
  });

  it("rejects a tampered cookie", async () => {
    const jwe = await sealSession(PAYLOAD, SECRET);
    const tampered = jwe.slice(0, -3) + (jwe.endsWith("aaa") ? "bbb" : "aaa");
    strictEqual(await openSession(tampered, SECRET), null);
  });

  it("rejects a cookie sealed with another secret", async () => {
    const jwe = await sealSession(PAYLOAD, SECRET);
    const otherSecret = new Uint8Array(32).fill(9);
    strictEqual(await openSession(jwe, otherSecret), null);
  });

  it("rejects an expired session", async () => {
    const expired: SessionPayload = { subject: "user-1", expiresAt: Math.floor(Date.now() / 1000) - 10 };
    const jwe = await sealSession(expired, SECRET);
    strictEqual(await openSession(jwe, SECRET), null);
  });

  it("exposes only safe cookie names and attributes", () => {
    strictEqual(SESSION_COOKIE_NAME, "rex.session");
    strictEqual(ATTEMPT_COOKIE_NAME, "rex.auth.attempt");
    const attrs = sessionCookieAttributes(3600, true);
    strictEqual(attrs.httpOnly, true);
    strictEqual(attrs.sameSite, "lax");
    strictEqual(attrs.path, "/");
    strictEqual(attrs.secure, true);
    const insecure = sessionCookieAttributes(3600, false);
    strictEqual(insecure.secure, false);
    // Bounded lifetimes: the attempt cookie is minutes, the session bounded.
    strictEqual(ATTEMPT_COOKIE_MAX_AGE_SECONDS <= 600, true);
    strictEqual(SESSION_MAX_AGE_SECONDS <= 12 * 3600, true);
  });

  it("accepts only same-origin relative returnTo paths", () => {
    strictEqual(isSafeReturnTo("/overview"), true);
    strictEqual(isSafeReturnTo("/overview?tab=1"), true);
    strictEqual(isSafeReturnTo("//evil.example.com/overview"), false);
    strictEqual(isSafeReturnTo("https://evil.example.com/"), false);
    strictEqual(isSafeReturnTo("http://localhost:3000/overview"), false);
    strictEqual(isSafeReturnTo("/\\evil"), false);
    strictEqual(isSafeReturnTo("/api/auth/..//evil"), false);
  });
});
