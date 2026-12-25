// Accessibility and responsive QA baseline (issue #316).
//
// Automated with @axe-core/playwright (pinned, MPL-2.0, dev-only) plus
// keyboard/viewport/contrast/reduced-motion checks; the manual checks that
// cannot be automated are documented in docs/ui/accessibility-baseline.md.
// No screenshot snapshots: everything asserted here is semantic or computed
// style, so the suite stays deterministic.
import { expect, test, type Page } from "@playwright/test";

import { AxeBuilder } from "@axe-core/playwright";

import { E2E_PROJECT_ID } from "./fixtures";
import { startFakeIdp, stopFakeIdp } from "./fake-idp";

// The signed-in scans ride the full fake-IdP authorization flow, so this
// file owns the same lifecycle as web.spec.ts (see fake-idp.ts).
test.beforeAll(async () => {
  await startFakeIdp();
});

test.afterAll(async () => {
  await stopFakeIdp();
});

// Impact levels that block: critical and serious. Moderate/minor findings are
// tracked in the baseline document rather than failing the suite.
const BLOCKING_IMPACTS = new Set(["critical", "serious"]);

async function scan(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  return results.violations
    .filter((violation) => violation.impact && BLOCKING_IMPACTS.has(violation.impact))
    .map((violation) => `${violation.id} (${violation.impact}): ${violation.nodes.length} node(s)`);
}

function assertNoBlockingViolations(violations: string[], where: string): void {
  expect(violations, `axe found blocking violations on ${where}`).toEqual([]);
}

test.describe("accessibility scans (issue #316)", () => {
  test("the landing page passes axe in dark and light themes", async ({ page }) => {
    await page.goto("/");
    assertNoBlockingViolations(await scan(page), "landing (dark default)");

    await page.emulateMedia({ colorScheme: "light" });
    await page.getByRole("button", { name: "Switch to light theme" }).click();
    await expect(page.locator("body")).toHaveCSS("background-color", "rgb(247, 249, 251)");
    assertNoBlockingViolations(await scan(page), "landing (light)");
  });

  test("the overview passes axe when signed in", async ({ page }) => {
    await page.goto("/overview");
    await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
    assertNoBlockingViolations(await scan(page), "overview");
  });

  test("the artifact upload screen passes axe", async ({ page }) => {
    await page.goto(`/projects/${E2E_PROJECT_ID}/upload`);
    await expect(page.getByRole("heading", { name: "Artifact upload", level: 1 })).toBeVisible();
    assertNoBlockingViolations(await scan(page), "upload");
  });

  test("the evidence explorer passes axe with populated data", async ({ page }) => {
    await page.route("**/api/projects/*/evidence*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([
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
        ]),
      }),
    );
    await page.goto(`/projects/${E2E_PROJECT_ID}/evidence`);
    await expect(page.getByRole("heading", { name: "Evidence", level: 1 })).toBeVisible();
    await expect(page.getByRole("table")).toBeVisible();
    assertNoBlockingViolations(await scan(page), "evidence");
  });

  test("the not-found page passes axe", async ({ page }) => {
    await page.goto("/this-route-does-not-exist");
    await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
    assertNoBlockingViolations(await scan(page), "not-found");
  });
});

test.describe("keyboard navigation (issue #316)", () => {
  test("the skip link moves focus to main content and shows a visible focus ring", async ({ page }) => {
    await page.goto("/overview");
    await expect(page.getByRole("navigation", { name: "Primary" })).toBeVisible(); // signed in

    await page.keyboard.press("Tab");
    const focused = page.locator(":focus");
    await expect(focused).toHaveClass(/shell__skip-link/);

    await page.keyboard.press("Enter");
    await expect(page.locator("#shell-main")).toBeFocused();

    // Visible focus: the focused element must carry a non-zero outline (the
    // #305 focus-ring tokens), so focus is never conveyed by subtlety alone.
    const outlineWidth = await page.evaluate(() => {
      const active = document.activeElement as HTMLElement | null;
      return active ? getComputedStyle(active).outlineWidth : "0px";
    });
    expect(Number.parseFloat(outlineWidth)).toBeGreaterThan(0);
  });

  test("the drawer keeps focus accessible: focus moves in and Escape returns it", async ({ page }) => {
    await page.setViewportSize({ width: 820, height: 1180 }); // tablet: drawer mode
    await page.goto("/overview");
    await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();

    await page.getByRole("button", { name: "Open navigation" }).click();
    const drawerNav = page.getByRole("navigation", { name: "Primary" });
    // The closed drawer is transform-translated off-screen (still rendered),
    // so visibility alone cannot prove state — the shell root class can.
    await expect(page.locator(".shell--drawer-open")).toHaveCount(1);
    await expect(drawerNav).toBeFocused(); // focus moved into the drawer

    await page.keyboard.press("Escape");
    await expect(page.locator(".shell--drawer-open")).toHaveCount(0);
    await expect(page.locator(":focus")).toHaveClass(/shell__drawer-open/); // focus back on the trigger
  });
});

test.describe("responsive baseline (issue #316)", () => {
  const VIEWPORTS = [
    { name: "desktop", width: 1280, height: 800 },
    { name: "tablet", width: 820, height: 1180 },
    { name: "mobile", width: 390, height: 844 },
  ] as const;

  for (const viewport of VIEWPORTS) {
    test(`no critical horizontal overflow at ${viewport.name} on the main routes`, async ({ page }) => {
      await page.setViewportSize({ width: viewport.width, height: viewport.height });
      for (const path of ["/", "/overview", `/projects/${E2E_PROJECT_ID}/upload`, `/projects/${E2E_PROJECT_ID}/evidence`]) {
        await page.route("**/api/projects/*/evidence*", (route) =>
          route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) }),
        );
        await page.goto(path);
        await expect(page.locator("body")).toBeVisible();
        const overflow = await page.evaluate(() => {
          const element = document.scrollingElement ?? document.documentElement;
          return element.scrollWidth - element.clientWidth;
        });
        expect(overflow, `${path} overflows horizontally at ${viewport.name}`).toBeLessThanOrEqual(1);
      }
    });
  }

  test("the evidence table keeps long identifiers usable without clipping", async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.route("**/api/projects/*/evidence*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([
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
        ]),
      }),
    );
    await page.goto(`/projects/${E2E_PROJECT_ID}/evidence`);
    await expect(page.getByRole("table")).toBeVisible();

    // The full hash is present in the DOM and its cell wraps instead of
    // forcing the page wider (overflow-wrap: anywhere).
    await expect(page.getByText("11".repeat(32)).first()).toBeVisible();
    const cellScroll = await page.evaluate(() => {
      const cell = document.querySelector(".evidence__table td");
      return cell ? cell.scrollWidth - cell.clientWidth : 0;
    });
    const pageOverflow = await page.evaluate(() => {
      const element = document.scrollingElement ?? document.documentElement;
      return element.scrollWidth - element.clientWidth;
    });
    expect(pageOverflow).toBeLessThanOrEqual(1);
    expect(cellScroll).toBeLessThanOrEqual(2);
  });

  test("the reduced-motion preference removes the decorative drawer transition", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/overview");
    await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
    const transition = await page.evaluate(() => {
      const sidebar = document.querySelector(".shell__sidebar");
      return sidebar ? getComputedStyle(sidebar).transitionDuration : "";
    });
    expect(transition === "0s" || transition === "").toBe(true);
  });
});
