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
