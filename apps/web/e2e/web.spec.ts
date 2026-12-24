// Browser E2E for the web app (issues #30, #307). The home page renders and the sign-in link
// navigates to the OIDC issuer's authorization endpoint with the right query shape. The fake IdP
// (fake-idp.ts) is a real HTTP server owned by the suite, so the full authorization-code + PKCE
// flow runs against a key generated at test time — no Keycloak needed.
import { expect, test } from "@playwright/test";

import {
  fakeIdpCaptured,
  setFakeIdpMode,
  startFakeIdp,
  stopFakeIdp,
} from "./fake-idp";

// The fake IdP is a real HTTP server (see fake-idp.ts): the app talks to it
// server-side for discovery, token exchange and JWKS, and the browser only
// sees the authorization redirect. It lives for the whole suite.
test.beforeAll(async () => {
  await startFakeIdp();
});

test.afterAll(async () => {
  await stopFakeIdp();
});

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
