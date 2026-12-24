// Browser E2E for the web app (issue #30). The app's home page renders and the sign-in link
// navigates to the OIDC issuer's authorization endpoint with the right query shape. CI runs the
// app with REX_OIDC_ISSUER pointed at a path of the app itself, so the redirect lands on a real
// (404) page instead of a connection error and the URL is assertable without a Keycloak.
import { expect, test } from "@playwright/test";

const issuer = process.env.REX_OIDC_ISSUER || "http://127.0.0.1:3100/oidc-fake";

test("the home page renders the product and the sign-in link", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "REX" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
});

test("sign in redirects to the identity provider's authorization endpoint", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.waitForURL(new RegExp(`^${issuer.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
  const url = new URL(page.url());
  expect(url.pathname).toContain("/protocol/openid-connect/auth");
  expect(url.searchParams.get("client_id")).toBe("rex-web");
  expect(url.searchParams.get("response_type")).toBe("code");
  expect(url.searchParams.get("scope")).toContain("openid");
  expect(url.searchParams.get("redirect_uri")).toBe(process.env.REX_OIDC_REDIRECT_URI);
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
