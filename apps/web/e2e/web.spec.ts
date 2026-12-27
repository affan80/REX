// Browser E2E for the web app (issues #30, #307, and the authentication
// lifecycle #341). The home page renders and the sign-in link navigates to the
// OIDC issuer's authorization endpoint with the right query shape. The fake
// IdP (fake-idp.ts) is a Keycloak-realm-shaped real HTTP server owned by the
// suite, so the full authorization-code + PKCE flow (and the refresh grant)
// runs against a key generated at test time — no Keycloak needed.
import { createHash } from "node:crypto";

import { EncryptJWT } from "jose";

import { expect, test } from "@playwright/test";

import { E2E_PROJECT_ID } from "./fixtures";

import {
  E2E_SUBJECT,
  fakeIdpCaptured,
  setFakeIdpMode,
  startFakeIdp,
  stopFakeIdp,
} from "./fake-idp";

// The fake IdP is a real HTTP server (see fake-idp.ts): the app talks to it
// server-side for discovery, token exchange, JWKS and the refresh grant, and
// the browser only sees the authorization redirect. It lives for the whole
// suite.
test.beforeAll(async () => {
  await startFakeIdp();
});

test.afterAll(async () => {
  await stopFakeIdp();
});

/**
 * Seal a crafted session cookie exactly the way the app seals them (same
 * secret, same JWE envelope semantics as lib/session.ts): `rex_ex` carries
 * the authentication expiry, the envelope dies at issuedAt + 8h, `rex_rt`
 * holds the provider refresh token, `rex_ia` anchors the hard window.
 */
async function sealCraftedSession(input: {
  expiresAt: number;
  issuedAt: number;
  refreshToken?: string;
}): Promise<string> {
  const secretValue = process.env.REX_SESSION_SECRET;
  if (!secretValue) throw new Error("REX_SESSION_SECRET must be set for the E2E suite");
  const secret = Buffer.from(secretValue, "base64");
  return new EncryptJWT({
    sub: E2E_SUBJECT,
    rex_ex: input.expiresAt,
    ...(input.refreshToken ? { rex_rt: input.refreshToken } : {}),
    rex_ia: input.issuedAt,
  })
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuedAt()
    .setExpirationTime(input.issuedAt + 8 * 3600)
    .encrypt(new Uint8Array(secret));
}

test("the home page renders the product and the sign-in link", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "REX" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
});

test("sign in sends the ADR-0013 authorization parameters", async ({ page }) => {
  // The 302 chain is too fast to catch mid-flight; assert on the request the
  // fake IdP actually received for the authorization redirect.
  await page.goto("/");
  await page.getByRole("link", { name: "Sign in" }).click();
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible(); // flow completed

  const authQuery = fakeIdpCaptured().authQuery;
  expect(authQuery.response_type).toBe("code");
  expect(authQuery.client_id).toBe("rex-web");
  expect(authQuery.scope).toContain("openid");
  expect(authQuery.redirect_uri).toBe(process.env.REX_OIDC_REDIRECT_URI);
  expect(authQuery.state).toBeTruthy();
  expect(authQuery.nonce).toBeTruthy();
  expect(authQuery.code_challenge).toBeTruthy();
  expect(authQuery.code_challenge_method).toBe("S256");
});

// Theme foundation (issue #305): dark is the default, light is selectable and
// the choice persists across reloads (the init script re-applies it pre-paint).
test("the app renders the dark theme by default", async ({ page }) => {
  await page.addInitScript(() => localStorage.removeItem("rex.theme"));
  await page.goto("/");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(11, 13, 16)");
  await expect(page.locator("body")).toHaveCSS("color", "rgb(232, 237, 243)");
});

test("the theme toggle switches to light, persists it, and switches back", async ({ page }) => {
  await page.goto("/");
  // The button is SSR-rendered but interactive only after hydration; the
  // mount effect writing data-theme is the hydration marker.
  await expect(page.locator("html")).toHaveAttribute("data-theme", /dark|light/);
  await page.getByRole("button", { name: "Switch to light theme" }).click();
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(247, 249, 251)");
  await expect(page.locator("body")).toHaveCSS("color", "rgb(16, 22, 32)");

  await page.reload();
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(247, 249, 251)");
  await expect(page.getByRole("button", { name: "Switch to dark theme" })).toBeVisible();

  await page.getByRole("button", { name: "Switch to dark theme" }).click();
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(11, 13, 16)");
});

// Workspace shell (issue #306): the shell wraps workspace routes, the active
// route is marked, planned features are explicit, and the sidebar collapses.
test("the overview page renders inside the workspace shell", async ({ page }) => {
  await page.goto("/overview");
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Breadcrumb" })).toContainText("Overview");
  await expect(page.getByRole("contentinfo")).toContainText("REX web");

  const overviewLink = page.getByRole("link", { name: "Overview" });
  await expect(overviewLink).toHaveAttribute("aria-current", "page");

  // Planned destinations are explicit, never fake links: they are disabled
  // buttons with a visible "Planned" badge and a title explaining why.
  const planned = page.getByRole("button", { name: /Planned$/ });
  const plannedCount = await planned.count();
  expect(plannedCount).toBeGreaterThanOrEqual(7);
  const findings = page.getByRole("button", { name: /Findings/ });
  await expect(findings).toHaveAttribute("aria-disabled", "true");
  await expect(findings).toHaveAttribute("title", /No findings API/);

  // No account menu: authentication is not wired yet (#307).
  await expect(page.getByRole("button", { name: /sign out|account/i })).toHaveCount(0);
});

test("the sidebar collapses and expands on desktop", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/overview");
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();

  const collapse = page.getByRole("button", { name: "Collapse sidebar" });
  await expect(page.locator("html")).toHaveAttribute("data-theme", /dark|light/); // hydrated
  await collapse.click();
  await expect(page.getByRole("button", { name: "Expand sidebar" })).toBeVisible();
  await expect(page.locator(".shell__sidebar")).toHaveCSS("width", "68px");
  await page.getByRole("button", { name: "Expand sidebar" }).click();
  await expect(page.locator(".shell__sidebar")).toHaveCSS("width", "240px");
});

test("the context inspector opens and collapses without horizontal overflow", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/overview");
  await page.getByRole("button", { name: "Toggle context inspector" }).click();
  await expect(page.getByRole("complementary", { name: "Context inspector" })).toBeVisible();
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth <= document.documentElement.clientWidth,
  );
  expect(overflow).toBe(true);

  await page.getByRole("button", { name: "Toggle context inspector" }).click();
  await expect(page.getByRole("complementary", { name: "Context inspector" })).toHaveCount(0);
});

test("narrow screens open navigation as a drawer", async ({ page }) => {
  await page.setViewportSize({ width: 480, height: 800 });
  await page.goto("/overview");
  // Off-screen (translateX(-100%)) rather than hidden: assert the box.
  let box = await page.locator(".shell__sidebar").boundingBox();
  expect(box?.x ?? 0).toBeLessThan(0);

  await page.getByRole("button", { name: "Open navigation" }).click();
  // Poll through the 120ms slide-in transition.
  await expect
    .poll(async () => (await page.locator(".shell__sidebar").boundingBox())?.x ?? -1)
    .toBe(0);
  await expect(page.getByRole("link", { name: "Overview" })).toBeInViewport();

  await page.keyboard.press("Escape");
  await expect
    .poll(async () => (await page.locator(".shell__sidebar").boundingBox())?.x ?? 0)
    .toBeLessThan(0);
});

// Authentication flow (issue #307): the session boundary, the state binding,
// login cancellation, and sign-out — exercised against the test-owned IdP.
test("workspace routes redirect unauthenticated requests into the login flow", async ({ request }) => {
  const response = await request.get("/overview", { maxRedirects: 0 });
  expect(response.status()).toBe(307);
  const location = response.headers()["location"];
  expect(location).toContain("/api/auth/login");
  expect(location).toContain("next=%2Foverview");
});

test("an unreachable identity provider fails closed", async ({ page }) => {
  setFakeIdpMode("fail-discovery");
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/auth\/cancelled\?reason=unavailable/);
  await expect(page.getByText("Authentication is temporarily unavailable")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Primary" })).toHaveCount(0);
});

test("sign-in completes through the identity provider and opens the workspace", async ({ page }) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();

  // The code exchange carried the real PKCE verifier (43+ chars).
  expect(fakeIdpCaptured().verifier.length).toBeGreaterThanOrEqual(43);

  // The session cookie is HttpOnly and Lax; no token material in storage.
  const cookies = await page.context().cookies();
  const session = cookies.find((cookie) => cookie.name === "rex.session");
  expect(session).toBeTruthy();
  expect(session?.httpOnly).toBe(true);
  expect(session?.sameSite.toLowerCase()).toBe("lax");
  const storage = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }));
  expect(storage).not.toContain("token");
  expect(storage).not.toContain("e2e-access-token");
  expect(storage).not.toContain("eyJ"); // no JWT-looking value
});

test("a forged state is rejected without a session", async ({ page }) => {
  setFakeIdpMode("tamper-state");
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/auth\/cancelled\?reason=state/);
  await expect(page.getByText("We could not verify that this response belongs to the sign-in")).toBeVisible();
  const cookies = await page.context().cookies();
  expect(cookies.find((cookie) => cookie.name === "rex.session")).toBeUndefined();
});

test("login cancellation lands on the cancelled page without a session", async ({ page }) => {
  setFakeIdpMode("deny");
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/auth\/cancelled\?reason=denied/);
  await expect(page.getByText("You cancelled sign-in")).toBeVisible();
  const cookies = await page.context().cookies();
  expect(cookies.find((cookie) => cookie.name === "rex.session")).toBeUndefined();
});

// Refresh lifecycle (issue #341): PKCE consistency, single-use codes,
// transparent renewal of an expired session inside the bounded window, and
// fail-closed fallbacks to a fresh login.
test("the exchanged verifier is the challenge the app sent (PKCE S256)", async ({ page }) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  const captured = fakeIdpCaptured();
  // The IdP enforces this too (it rejects a wrong verifier with
  // invalid_grant); asserting it here pins the property the app must keep.
  const derived = createHash("sha256").update(captured.verifier).digest("base64url");
  expect(derived).toBe(captured.authQuery.code_challenge);
});

test("a consumed authorization code cannot mint a second session", async ({ page }) => {
  // First login completes and consumes the code.
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  const consumedCode = fakeIdpCaptured().code;

  // Start a second attempt without completing it: the previous session cookie
  // is dropped first so the login route starts a fresh attempt, whose attempt
  // cookie lands in the shared context jar and whose authorization URL (with
  // its fresh state) is captured without the browser following it.
  await page.context().clearCookies();
  const attempt = await page.context().request.get("/api/auth/login", { maxRedirects: 0 });
  expect(attempt.status()).toBe(307);
  const authorizationUrl = new URL(attempt.headers()["location"] as string);
  const freshState = authorizationUrl.searchParams.get("state");
  expect(freshState).toBeTruthy();

  // Replay the consumed code against the fresh state: state matches, but the
  // token endpoint refuses the spent code — fail closed, no session.
  await page.goto(`/api/auth/callback?code=${consumedCode}&state=${freshState}`);
  await expect(page).toHaveURL(/\/auth\/cancelled\?reason=invalid/);
  const cookies = await page.context().cookies();
  expect(cookies.find((cookie) => cookie.name === "rex.session")).toBeUndefined();
});

test("an expired session renews transparently and preserves the deep link", async ({ page, baseURL }) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  const authRequestsBefore = fakeIdpCaptured().authRequests;
  const tokenRequestsBefore = fakeIdpCaptured().tokenRequests;

  // Age the session: authentication expired minutes ago, but the envelope and
  // its provider refresh token are still inside the hard window.
  const now = Math.floor(Date.now() / 1000);
  const crafted = await sealCraftedSession({
    expiresAt: now - 120,
    issuedAt: now - 3600,
    refreshToken: fakeIdpCaptured().currentRefreshToken ?? undefined,
  });
  await page.context().addCookies([
    { name: "rex.session", value: crafted, url: baseURL ?? "http://localhost:3100", httpOnly: true, sameSite: "Lax" },
  ]);

  // The deep link opens without any IdP interaction: the refresh grant is a
  // server-side token-endpoint call, not a fresh authorization request.
  await page.goto("/projects");
  await expect(page).toHaveURL(/\/projects$/);
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();

  expect(fakeIdpCaptured().authRequests).toBe(authRequestsBefore); // no re-login
  expect(fakeIdpCaptured().tokenRequests).toBeGreaterThan(tokenRequestsBefore); // refresh grant ran
  // The renewed session is valid again and still HttpOnly.
  const cookies = await page.context().cookies();
  const session = cookies.find((cookie) => cookie.name === "rex.session");
  expect(session?.httpOnly).toBe(true);
});

test("a session inside the refresh window renews before it expires", async ({ page, baseURL }) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  const authRequestsBefore = fakeIdpCaptured().authRequests;

  // 30 seconds left — inside the proactive refresh window, still valid.
  const now = Math.floor(Date.now() / 1000);
  const crafted = await sealCraftedSession({
    expiresAt: now + 30,
    issuedAt: now - 3600,
    refreshToken: fakeIdpCaptured().currentRefreshToken ?? undefined,
  });
  await page.context().addCookies([
    { name: "rex.session", value: crafted, url: baseURL ?? "http://localhost:3100", httpOnly: true, sameSite: "Lax" },
  ]);

  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();
  expect(fakeIdpCaptured().authRequests).toBe(authRequestsBefore); // no re-login
});

test("an expired session without a refresh token falls back to a fresh login", async ({ page, baseURL }) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  const authRequestsBefore = fakeIdpCaptured().authRequests;

  const now = Math.floor(Date.now() / 1000);
  const crafted = await sealCraftedSession({ expiresAt: now - 120, issuedAt: now - 3600 });
  await page.context().addCookies([
    { name: "rex.session", value: crafted, url: baseURL ?? "http://localhost:3100", httpOnly: true, sameSite: "Lax" },
  ]);

  // No refresh capability: the workspace route re-authenticates from scratch.
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();
  expect(fakeIdpCaptured().authRequests).toBe(authRequestsBefore + 1);
});

test("a rejected refresh grant fails closed into a fresh login", async ({ page, baseURL }) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  const authRequestsBefore = fakeIdpCaptured().authRequests;

  // The crafted cookie carries a refresh token the provider never issued —
  // the refresh grant must fail and the user must land in a fresh login.
  const now = Math.floor(Date.now() / 1000);
  const crafted = await sealCraftedSession({
    expiresAt: now - 120,
    issuedAt: now - 3600,
    refreshToken: "stale-never-issued-refresh-token",
  });
  await page.context().addCookies([
    { name: "rex.session", value: crafted, url: baseURL ?? "http://localhost:3100", httpOnly: true, sameSite: "Lax" },
  ]);

  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();
  expect(fakeIdpCaptured().authRequests).toBe(authRequestsBefore + 1);
});

test("a rotated provider signing key is accepted without stale trust", async ({ page }) => {
  // The realm rotates its signing key; the JWKS serves both keys and the next
  // login must succeed against the new key (jose refetches on unknown kid).
  setFakeIdpMode("rotate-keys");
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/overview$/);
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();
});

test("sign out clears the session and closes the workspace again", async ({ page, request }) => {
  await page.goto("/overview");
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible();

  await page.goto("/");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();

  // The workspace is closed again: cookie-less requests restart the flow.
  const response = await request.get("/overview", { maxRedirects: 0 });
  expect(response.status()).toBe(307);
  expect(response.headers()["location"]).toContain("/api/auth/login");
});

// Security headers (issue #314): the served CSP and the hardening headers on
// real responses, plus one representative blocked behaviour — an injected
// nonce-less inline script must be stopped by the policy, not just declared.
test("application responses carry the CSP and hardening headers", async ({ page }) => {
  const response = await page.goto("/");
  const headers = response?.headers() ?? {};

  const csp = headers["content-security-policy"] ?? "";
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("script-src 'self' 'nonce-");
  expect(csp).toContain("'strict-dynamic'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).toContain("form-action 'self'");
  const scriptSrc = /script-src ([^;]+);/.exec(csp)?.[1] ?? "";
  expect(scriptSrc).not.toContain("unsafe-inline");
  expect(scriptSrc).not.toContain("unsafe-eval");
  expect(csp).not.toContain("*"); // no wildcard sources anywhere

  expect(headers["x-frame-options"]).toBe("DENY");
  expect(headers["x-content-type-options"]).toBe("nosniff");
  expect(headers["referrer-policy"]).toBe("strict-origin-when-cross-origin");
  expect(headers["permissions-policy"]).toContain("camera=()");
  expect(headers["permissions-policy"]).toContain("microphone=()");
});

test("a cross-origin image is blocked by the CSP (representative enforcement)", async ({ page }) => {
  // img-src 'self' blocks before any network activity and fires a
  // securitypolicyviolation — a deterministic proof the served policy is
  // actively enforced, not merely declared.
  await page.goto("/");
  const directive = await page.evaluate(
    () =>
      new Promise<string>((resolve) => {
        document.addEventListener(
          "securitypolicyviolation",
          (event) => resolve(event.effectiveDirective),
          { once: true },
        );
        const img = document.createElement("img");
        img.src = "http://127.0.0.1:9/blocked-by-csp.png";
        document.body.append(img);
      }),
  );
  expect(directive).toBe("img-src");
});

// Shared states (issue #315): the global not-found page is reachable,
// restrained, and offers both escape hatches.
test("unknown addresses render the not-found page", async ({ page }) => {
  await page.goto("/this-route-does-not-exist");
  await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
  await expect(page.getByText("The address does not match anything in this workspace.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Go to the workspace" })).toBeVisible();
  await expect(page.getByRole("link", { name: "return to the start" })).toBeVisible();
  // No stack traces or internals on the error surface.
  const body = await page.locator("body").innerText();
  expect(body).not.toMatch(/error|exception|stack|at /i);
});

// Overview health/readiness (issue #308). The client states are driven two
// ways: unmocked against the real /api/health handler (which honestly reports
// an unconfigured API origin in this E2E deployment), and via page.route on
// the browser-visible /api/health request — that hop passes through the
// browser, so a routed fixture is a client-state fixture, not a faked
// backend. Server-side classification itself is covered by unit tests.

type HealthPayload = {
  baseUrlConfigured: boolean;
  liveness: { kind: string; observedAt: string; reason?: string };
  readiness: { kind: string; observedAt: string; reason?: string };
};

function payload(
  liveness: { kind: string; reason?: string },
  readiness: { kind: string; reason?: string },
): HealthPayload {
  const observedAt = new Date().toISOString();
  return {
    baseUrlConfigured: true,
    liveness: { ...liveness, observedAt },
    readiness: { ...readiness, observedAt },
  };
}

const READY = { kind: "ready" };

test("the overview reports an unconfigured API origin honestly", async ({ page }) => {
  // No REX_API_BASE_URL is set in the E2E deployment, so the real handler
  // answers "unconfigured": the overview must not invent a healthy state.
  await page.goto("/overview");
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();

  const health = page.locator(".health");
  await expect(health).toBeVisible();
  await expect(health.getByText("API process", { exact: true })).toBeVisible();
  await expect(health.getByText("Dependencies", { exact: true })).toBeVisible();
  await expect(health.getByText("Not configured", { exact: true })).toHaveCount(2);
  await expect(health.getByText(/cannot be observed/)).toHaveCount(2);

  // Capability cards name the missing capability without implying an error.
  for (const capability of ["Projects", "Artifacts", "Evidence", "Findings", "Workers", "AI gateway", "Project metrics"]) {
    await expect(page.getByRole("heading", { name: capability, level: 3, exact: true })).toBeVisible();
  }
  // No activity section: no activity API exists, so none is rendered.
  await expect(page.getByRole("heading", { name: /activity/i })).toHaveCount(0);
});

test("the overview shows ready health when both endpoints answer", async ({ page }) => {
  await page.route("**/api/health", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(payload(READY, READY)) }),
  );
  await page.goto("/overview");
  const health = page.locator(".health");
  await expect(health.getByText("Ready", { exact: true })).toHaveCount(2);
  await expect(health.getByText(/Observed at/)).toHaveCount(2);
  // The panel announces asynchronous updates politely.
  await expect(health).toHaveAttribute("aria-live", "polite");
});

test("the overview distinguishes process health from dependency readiness", async ({ page }) => {
  await page.route("**/api/health", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(payload(READY, { kind: "not-ready" })),
    }),
  );
  await page.goto("/overview");
  const health = page.locator(".health");
  await expect(health.getByText("Ready", { exact: true })).toHaveCount(1);
  await expect(health.getByText("Not ready", { exact: true })).toHaveCount(1);
  await expect(health.getByText(/dependency check is failing/)).toBeVisible();
});

test("an unreachable API is reported without claiming a state", async ({ page }) => {
  await page.route("**/api/health", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(payload({ kind: "unreachable", reason: "fetch failed" }, { kind: "unreachable", reason: "timed out" })),
    }),
  );
  await page.goto("/overview");
  const health = page.locator(".health");
  await expect(health.getByText("Unreachable", { exact: true })).toHaveCount(2);
  await expect(health.getByText(/fetch failed/)).toBeVisible();
  await expect(health.getByText(/timed out/)).toBeVisible();
  // Nothing on the panel claims the API is healthy.
  await expect(health.getByText("Ready", { exact: true })).toHaveCount(0);
});

test("a malformed API answer is shown as unknown, never healthy", async ({ page }) => {
  await page.route("**/api/health", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(payload({ kind: "unknown" }, { kind: "unknown" })),
    }),
  );
  await page.goto("/overview");
  const health = page.locator(".health");
  await expect(health.getByText("Unknown", { exact: true })).toHaveCount(2);
  await expect(health.getByText(/no status is claimed/)).toHaveCount(2);
});

test("the health panel retries without a full page reload", async ({ page }) => {
  let ready = true;
  await page.route("**/api/health", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(ready ? payload(READY, READY) : payload(READY, { kind: "not-ready" })),
    }),
  );
  await page.goto("/overview");
  const health = page.locator(".health");
  await expect(health.getByText("Ready", { exact: true })).toHaveCount(2);

  // Mark the window: a full reload would wipe it.
  await page.evaluate(() => {
    (window as unknown as { e2eMarker: boolean }).e2eMarker = true;
  });

  ready = false;
  await health.getByRole("button", { name: "Check again" }).click();
  await expect(health.getByText("Not ready", { exact: true })).toHaveCount(1);
  await expect(health.getByText("Ready", { exact: true })).toHaveCount(1);
  const marker = await page.evaluate(() => (window as unknown as { e2eMarker?: boolean }).e2eMarker);
  expect(marker).toBe(true); // same document: the retry never reloaded the page
});

// Artifact upload (issue #310). The screen lives at /projects/{projectId}/upload;
// the workspace layout (not the middleware path list) protects it, so an
// unauthenticated visit rides the full fake-IdP flow and lands back there.
// The browser-visible relay request (/api/projects/*/artifacts) is driven
// with page.route fixtures for the client states; the relay itself streams
// to the API server-side (no mock upload endpoint exists in the app).

test("the artifact upload screen is protected and reached after sign-in", async ({ page }) => {
  await page.goto(`/projects/${E2E_PROJECT_ID}/upload`);
  await expect(page.getByRole("heading", { name: "Artifact upload", level: 1 })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible(); // flow completed

  // The intake labels the stored bytes as untrusted content, not a verdict.
  await expect(page.getByText("Untrusted content")).toBeVisible();
  await expect(page.getByText(/has not been reviewed or vetted/)).toBeVisible();

  const input = page.locator("#artifact-file");
  await expect(input).toBeVisible();
  await expect(page.getByText(/Maximum 2.0 GiB/)).toBeVisible();
});

test("a successful upload shows identity fields and never the storage key", async ({ page }) => {
  // The fixture deliberately includes the internal storage_key, emulating the
  // API's raw 201 body — the relay must strip it, so it must never render.
  await page.route("**/api/projects/*/artifacts*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        artifact_id: "0f0e0d0c-0b0a-49f8-8765-432109876543",
        project_id: E2E_PROJECT_ID,
        sha256: "ab".repeat(32),
        size: 5,
        request_id: "11111111-2222-4333-8444-555566667777",
        storage_key: "projects/7e57/artifacts/internal-should-never-render",
      }),
    }),
  );
  await page.goto(`/projects/${E2E_PROJECT_ID}/upload`);
  await page.locator("#artifact-file").setInputFiles({
    name: "benign-fixture.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("benign fixture bytes"), // 20 bytes, benign
  });
  await page.getByRole("button", { name: "Store in project" }).click();

  await expect(page.getByText("Stored successfully")).toBeVisible();
  await expect(page.getByText(/has not been analysed/)).toBeVisible();
  await expect(page.getByText("ab".repeat(32)).first()).toBeVisible();
  await expect(page.getByText(/5 bytes/)).toBeVisible();
  await expect(page.locator(".upload__meta").getByText(E2E_PROJECT_ID)).toBeVisible(); // from the response
  await expect(page.getByText(/Filename \(client-supplied\)/)).toBeVisible();
  await expect(page.getByText("benign-fixture.txt")).toBeVisible();
  await expect(page.getByText(/only from the upload response/)).toBeVisible();
  await expect(page.getByText(/no artifact read endpoint/)).toBeVisible();
  await expect(page.getByText(/internal-should-never-render/)).toHaveCount(0);
  await expect(page.getByText("storage_key")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Copy SHA-256" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy Project ID" })).toBeVisible();
});

test("oversize and forbidden uploads render their honest states", async ({ page }) => {
  await page.goto(`/projects/${E2E_PROJECT_ID}/upload`);

  // Client-side guidance refuses before any byte moves (task 2).
  await page.locator("#artifact-file").setInputFiles({
    name: "too-large.bin",
    mimeType: "application/octet-stream",
    buffer: Buffer.alloc(0), // empty file: guidance refuses on size
  });
  await expect(page.getByText("Select a non-empty file.")).toBeVisible();

  // Server-refused oversize (413) renders its fixed state.
  await page.route("**/api/projects/*/artifacts*", (route) =>
    route.fulfill({
      status: 413,
      contentType: "application/json",
      body: JSON.stringify({ status: 413, code: "oversize", request_id: "1" }),
    }),
  );
  await page.locator("#artifact-file").setInputFiles({
    name: "benign.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("benign"),
  });
  await page.getByRole("button", { name: "Store in project" }).click();
  await expect(page.getByText("Too large")).toBeVisible();
  await expect(page.getByText(/Nothing was stored/)).toBeVisible();

  // A project the account cannot write (403) is a first-class state.
  await page.unroute("**/api/projects/*/artifacts*");
  await page.route("**/api/projects/*/artifacts*", (route) =>
    route.fulfill({
      status: 403,
      contentType: "application/json",
      body: JSON.stringify({ status: 403, code: "forbidden", request_id: "1" }),
    }),
  );
  await page.getByRole("button", { name: "Start a new upload" }).click();
  await page.locator("#artifact-file").setInputFiles({
    name: "benign.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("benign"),
  });
  await page.getByRole("button", { name: "Store in project" }).click();
  await expect(page.getByText("Not allowed", { exact: true })).toBeVisible();
  await expect(page.getByText(/Check with the project owner/)).toBeVisible();
});

// Evidence explorer (issue #312). The screen lives at /projects/{projectId}/evidence
// behind the same session boundary; the browser-visible relay request is driven
// with page.route fixtures for the client states. The relay is a plain GET
// pass-through — no mutation surface exists anywhere (structural tests).

const EVIDENCE_FIXTURE = [
  {
    evidence_id: "aaaaaaaa-0000-4000-8000-000000000002",
    project_id: E2E_PROJECT_ID,
    permit_jti: "bbbbbbbb-0000-4000-8000-000000000002",
    artifact_sha256: "11".repeat(32),
    tool_name: "benign-analyser-b",
    result_hash: "22".repeat(32),
    signed_at: 1766636400,
    signature: "ab".repeat(64),
    signer_kid: "evidence-key-1",
  },
  {
    evidence_id: "aaaaaaaa-0000-4000-8000-000000000001",
    project_id: E2E_PROJECT_ID,
    permit_jti: "bbbbbbbb-0000-4000-8000-000000000001",
    artifact_sha256: "33".repeat(32),
    tool_name: "benign-analyser-a",
    result_hash: "44".repeat(32),
    signed_at: 1766630000,
    signature: "cd".repeat(64),
    signer_kid: "evidence-key-1",
  },
];

test("the evidence explorer is protected and lists records in server order", async ({ page }) => {
  await page.route("**/api/projects/*/evidence*", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(EVIDENCE_FIXTURE) }),
  );
  await page.goto(`/projects/${E2E_PROJECT_ID}/evidence`);
  await expect(page.getByRole("heading", { name: "Evidence", level: 1 })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible(); // flow completed

  const table = page.getByRole("table");
  await expect(table).toBeVisible();
  await expect(page.locator("caption")).toContainText("oldest last");

  // Server ordering preserved: record -002 (signed later) is listed first.
  const rows = table.locator("tbody tr");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("benign-analyser-b");
  await expect(rows.nth(1)).toContainText("benign-analyser-a");
  await expect(rows.nth(0)).toContainText("11".repeat(32));

  // Copy controls for ids and hashes.
  await expect(page.getByRole("button", { name: "Copy Evidence ID" }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy Artifact SHA-256" }).first()).toBeVisible();

  // The inspector shows all provenance metadata, presence — and the honest
  // verification statement, never a verified badge.
  await page.getByRole("button", { name: "Inspect", exact: true }).first().click();
  await expect(page.getByText("Evidence integrity")).toBeVisible();
  await expect(page.getByText("Permit JTI")).toBeVisible();
  await expect(page.getByText("Signer key ID")).toBeVisible();
  await expect(page.getByText("Signature present")).toBeVisible();
  await expect(page.getByText(/Verification unavailable/)).toBeVisible();
  await expect(page.getByText("Signature verified")).toHaveCount(0);
});

test("the evidence explorer shows empty and failure states honestly", async ({ page }) => {
  await page.route("**/api/projects/*/evidence*", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) }),
  );
  await page.goto(`/projects/${E2E_PROJECT_ID}/evidence`);
  await expect(page.getByText("No evidence yet")).toBeVisible();
  await expect(page.getByText(/when analysis jobs produce signed results/)).toBeVisible();

  // Forbidden is a first-class state, not an error page.
  await page.unroute("**/api/projects/*/evidence*");
  await page.route("**/api/projects/*/evidence*", (route) =>
    route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify({ status: 403, code: "forbidden", request_id: "1" }) }),
  );
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByText("Not allowed")).toBeVisible();

  // Server failures render the shared failure state with a retry.
  await page.unroute("**/api/projects/*/evidence*");
  await page.route("**/api/projects/*/evidence*", (route) =>
    route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ status: 500, code: "internal", request_id: "1" }) }),
  );
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByText("Something failed on our side")).toBeVisible();
});

// Research notes (issue #309). The screen lives at /projects/{projectId}/notes
// behind the same session boundary; the relays (list GET, create POST) are the
// only network surface. Fixtures drive the client states at the browser
// boundary — the app's real relay logic stays unmocked.

const NOTES_FIXTURE = {
  items: [
    {
      id: "aaaaaaaa-0000-4000-8000-000000000001",
      project_id: E2E_PROJECT_ID,
      body: "first observation",
      created_at: "2026-12-01T10:00:00Z",
    },
    {
      id: "aaaaaaaa-0000-4000-8000-000000000002",
      project_id: E2E_PROJECT_ID,
      body: "second observation",
      created_at: "2026-12-02T10:00:00Z",
    },
  ],
  next_cursor: null,
};

const HOSTILE_NOTE = '<img src=x onerror=window.pwnedCanary=1><script>window.pwnedCanary=1</script>';

test("notes list in server order and a created note renders as text, never HTML", async ({ page }) => {
  const requestedUrls: string[] = [];
  let createdBody: unknown = null;
  page.on("request", (request) => {
    if (request.url().includes("/api/projects/")) requestedUrls.push(request.url());
  });
  await page.route("**/api/projects/*/notes*", (route) => {
    if (route.request().method() === "POST") {
      createdBody = route.request().postDataJSON();
      // The relay's JSON body is the contract's NoteIn; the 201 echoes a Note.
      return route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          id: "aaaaaaaa-0000-4000-8000-000000000003",
          project_id: E2E_PROJECT_ID,
          body: (createdBody as { body: string }).body,
          created_at: "2026-12-03T10:00:00Z",
        }),
      });
    }
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(NOTES_FIXTURE) });
  });

  await page.goto(`/projects/${E2E_PROJECT_ID}/notes`);
  await expect(page.getByRole("heading", { name: "Notes", level: 1 })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible(); // flow completed

  // Server order preserved: oldest first, exactly as returned.
  const list = page.getByRole("list", { name: /oldest first/ });
  const items = list.locator(".notes__item");
  await expect(items).toHaveCount(2);
  await expect(items.nth(0)).toContainText("first observation");
  await expect(items.nth(1)).toContainText("second observation");

  // A hostile note body is validated to the contract, sent verbatim as JSON —
  // and rendered as text: no element is created, nothing executes.
  await page.locator("#note-body").fill(HOSTILE_NOTE);
  await page.getByRole("button", { name: "Add note", exact: true }).click();
  await expect(page.getByText("Note added.")).toBeVisible();
  expect(createdBody).toEqual({ body: HOSTILE_NOTE });
  await expect(items).toHaveCount(3);
  await expect(items.nth(2)).toContainText(HOSTILE_NOTE, { useInnerText: true });
  await expect(list.locator("img")).toHaveCount(0);
  await expect(list.locator("script")).toHaveCount(0);
  const pwned = await page.evaluate(() => (window as { pwnedCanary?: boolean }).pwnedCanary ?? false);
  expect(pwned).toBe(false);

  // Scenario 13 analog: every relay request addressed the on-screen project.
  expect(requestedUrls.length).toBeGreaterThan(0);
  for (const url of requestedUrls) {
    expect(url).toContain(`/api/projects/${E2E_PROJECT_ID}/notes`);
  }
});

test("notes empty, forbidden, invalid and archived states render honestly", async ({ page }) => {
  // Empty: the API answered with an empty page; the composer stays available.
  await page.route("**/api/projects/*/notes*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ items: [], next_cursor: null }),
    }),
  );
  await page.goto(`/projects/${E2E_PROJECT_ID}/notes`);
  await expect(page.getByText("No notes yet")).toBeVisible();
  await expect(page.getByText(/the first one you add appears here/)).toBeVisible();
  await expect(page.locator("#note-body")).toBeVisible();

  // Forbidden is a first-class state, not an error page.
  await page.unroute("**/api/projects/*/notes*");
  await page.route("**/api/projects/*/notes*", (route) =>
    route.fulfill({
      status: 403,
      contentType: "application/json",
      body: JSON.stringify({ status: 403, code: "forbidden", request_id: "1" }),
    }),
  );
  await page.reload();
  await expect(page.getByText("Not allowed")).toBeVisible();

  // The composer refuses a contract-invalid body without a network call.
  await page.unroute("**/api/projects/*/notes*");
  await page.route("**/api/projects/*/notes*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(NOTES_FIXTURE),
    }),
  );
  await page.reload();
  const postRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/notes") && request.method() === "POST") postRequests.push(request.url());
  });
  await page.getByRole("button", { name: "Add note", exact: true }).click();
  await expect(page.getByText(/A note cannot be empty/)).toBeVisible();
  expect(postRequests.length).toBe(0);

  // An archived project refuses the write with 409: the composer says so.
  await page.route("**/api/projects/*/notes*", (route) => {
    if (route.request().method() === "POST") {
      return route.fulfill({
        status: 409,
        contentType: "application/json",
        body: JSON.stringify({ status: 409, code: "project_archived", request_id: "1" }),
      });
    }
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(NOTES_FIXTURE) });
  });
  await page.locator("#note-body").fill("should not land");
  await page.getByRole("button", { name: "Add note", exact: true }).click();
  await expect(page.getByText(/archived and read-only/)).toBeVisible();
  await expect(page.getByText("Note added.")).toHaveCount(0);
});
