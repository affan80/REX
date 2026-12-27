// Session guard (issue #307, refresh lifecycle issue #341). The session
// cookie is a JWE sealed with the server-side secret: opaque to the browser,
// unreadable by any script, and rejected when tampered with or expired.
// Nothing but the cookie name and attributes ever reaches the client.
//
// Refresh semantics (#341): the provider refresh token lives INSIDE the same
// JWE, the JWE envelope lifetime is the hard session window (decoupled from
// the authentication expiry), and only the refresh path may read an expired-
// but-refreshable session. The window is never extended: refresh only
// bridges inside the bounded lifetime of one authentication.
import { describe, it } from "node:test";
import { strictEqual } from "node:assert";

import {
  ATTEMPT_COOKIE_MAX_AGE_SECONDS,
  ATTEMPT_COOKIE_NAME,
  REFRESH_WINDOW_SECONDS,
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_SECONDS,
  isSafeReturnTo,
  openRefreshableSession,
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

describe("refreshable session envelope (issue #341)", () => {
  const now = Math.floor(Date.now() / 1000);

  it("roundtrips the refresh token inside the same JWE", async () => {
    const payload: SessionPayload = {
      subject: "user-1",
      expiresAt: now + 3600,
      refreshToken: "provider-refresh-token",
    };
    const jwe = await sealSession(payload, SECRET);
    const opened = await openSession(jwe, SECRET);
    strictEqual(opened?.subject, "user-1");
    strictEqual(opened?.refreshToken, "provider-refresh-token");
  });

  it("openSession stays null for an expired session even when refreshable", async () => {
    // The rendering path must never treat an expired session as valid; only
    // the dedicated refresh accessor may look inside it.
    const payload: SessionPayload = {
      subject: "user-1",
      expiresAt: now - 10,
      refreshToken: "provider-refresh-token",
    };
    const jwe = await sealSession(payload, SECRET);
    strictEqual(await openSession(jwe, SECRET), null);
  });

  it("openRefreshableSession reads an expired-but-in-window session", async () => {
    const payload: SessionPayload = {
      subject: "user-1",
      expiresAt: now - 10,
      refreshToken: "provider-refresh-token",
    };
    const jwe = await sealSession(payload, SECRET);
    const opened = await openRefreshableSession(jwe, SECRET);
    strictEqual(opened?.subject, "user-1");
    strictEqual(opened?.refreshToken, "provider-refresh-token");
  });

  it("openRefreshableSession returns null for a non-refreshable session", async () => {
    const jwe = await sealSession({ subject: "user-1", expiresAt: now + 3600 }, SECRET);
    strictEqual(await openRefreshableSession(jwe, SECRET), null);
  });

  it("the JWE envelope lifetime bounds refresh: beyond the window nothing is readable", async () => {
    // A session whose authentication window has passed: the JWE itself has
    // expired, so even the refresh path cannot read it — the total lifetime
    // stays bounded at SESSION_MAX_AGE from first authentication.
    const issuedAt = now - SESSION_MAX_AGE_SECONDS - 10;
    const stale: SessionPayload = {
      subject: "user-1",
      expiresAt: issuedAt + 10,
      refreshToken: "provider-refresh-token",
      issuedAt,
    };
    const jwe = await sealSession(stale, SECRET);
    strictEqual(await openRefreshableSession(jwe, SECRET), null);
    strictEqual(await openSession(jwe, SECRET), null);
  });

  it("openRefreshableSession rejects tampered cookies", async () => {
    const payload: SessionPayload = {
      subject: "user-1",
      expiresAt: now - 10,
      refreshToken: "provider-refresh-token",
    };
    const jwe = await sealSession(payload, SECRET);
    const tampered = jwe.slice(0, -3) + (jwe.endsWith("aaa") ? "bbb" : "aaa");
    strictEqual(await openRefreshableSession(tampered, SECRET), null);
  });

  it("the proactive refresh window is strictly bounded", () => {
    strictEqual(REFRESH_WINDOW_SECONDS > 0, true);
    // It must stay well below the session window so a refresh never
    // immediately re-triggers itself.
    strictEqual(REFRESH_WINDOW_SECONDS < SESSION_MAX_AGE_SECONDS, true);
  });
});
