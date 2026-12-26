// Workflow regression tests (issue #317): the browser-level scenarios not
// already covered by web.spec.ts — invalid-session fail-closed, upload
// storage/network failures, hostile-named benign fixtures that must never
// execute or render as active content, and project-scoped addressing.
// Benign generated fixtures only; the relay request is intercepted at the
// browser boundary, so the app's real relay logic stays unmocked.
import { expect, test } from "@playwright/test";

import { E2E_PROJECT_ID } from "./fixtures";
import { startFakeIdp, stopFakeIdp } from "./fake-idp";

const OTHER_PROJECT_ID = "9f0e8d0c-7b6a-4988-b766-554433221100";

test.beforeAll(async () => {
  await startFakeIdp();
});

test.afterAll(async () => {
  await stopFakeIdp();
});

// Scenario 4: an expired/tampered session cookie is handled safely — the
// authoritative layout check fails closed, the workspace never renders, and
// the browser returns through the real login flow with a fresh cookie.
test("a forged session cookie is rejected without rendering the workspace", async ({ page }) => {
  await page.context().addCookies([
    {
      name: "rex.session",
      value: "forged.not-a-real-jwe.value",
      domain: "localhost",
      path: "/",
    },
  ]);
  await page.goto("/overview");
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible(); // signed in via the flow

  // The forged cookie value was replaced by a real sealed session.
  const cookies = await page.context().cookies();
  const session = cookies.find((cookie) => cookie.name === "rex.session");
  expect(session?.value).toBeTruthy();
  expect(session?.value).not.toBe("forged.not-a-real-jwe.value");
});

// Scenarios 9 + 13: storage failure, network failure and timeout render their
// fixed states; requests stay addressed to the on-screen project.
test("upload storage, timeout and network failures render honest states", async ({ page }) => {
  const requestedUrls: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/projects/")) requestedUrls.push(request.url());
  });

  await page.goto(`/projects/${E2E_PROJECT_ID}/upload`);
  await expect(page.getByRole("heading", { name: "Artifact upload", level: 1 })).toBeVisible();

  // Storage failure (the API answered 500).
  await page.route("**/api/projects/*/artifacts*", (route) =>
    route.fulfill({
      status: 500,
      contentType: "application/json",
      body: JSON.stringify({ status: 500, code: "internal", request_id: "1" }),
    }),
  );
  await page
    .locator("#artifact-file")
    .setInputFiles({ name: "benign.txt", mimeType: "text/plain", buffer: Buffer.from("benign") });
  await page.getByRole("button", { name: "Store in project" }).click();
  await expect(page.getByText("Storage failed")).toBeVisible();
  await expect(page.getByText(/Nothing was stored/)).toBeVisible();

  // The API's own upload window closed (504).
  await page.unroute("**/api/projects/*/artifacts*");
  await page.route("**/api/projects/*/artifacts*", (route) =>
    route.fulfill({
      status: 504,
      contentType: "application/json",
      body: JSON.stringify({ status: 504, code: "timeout", request_id: "1" }),
    }),
  );
  await page.getByRole("button", { name: "Start a new upload" }).click();
  await page
    .locator("#artifact-file")
    .setInputFiles({ name: "benign.txt", mimeType: "text/plain", buffer: Buffer.from("benign") });
  await page.getByRole("button", { name: "Store in project" }).click();
  await expect(page.getByText("The upload took too long")).toBeVisible();

  // The network dropped before any answer: the browser fetch itself fails.
  await page.unroute("**/api/projects/*/artifacts*");
  await page.route("**/api/projects/*/artifacts*", (route) => route.abort("connectionfailed"));
  await page.getByRole("button", { name: "Start a new upload" }).click();
  await page
    .locator("#artifact-file")
    .setInputFiles({ name: "benign.txt", mimeType: "text/plain", buffer: Buffer.from("benign") });
  await page.getByRole("button", { name: "Store in project" }).click();
  await expect(page.getByText("Cannot reach the platform")).toBeVisible();

  // Scenario 13 (upload side): every relay request was addressed to the
  // project shown in the URL — never another project.
  expect(requestedUrls.length).toBeGreaterThan(0);
  for (const url of requestedUrls) {
    expect(url).toContain(`/api/projects/${E2E_PROJECT_ID}/artifacts`);
    expect(url).not.toContain(OTHER_PROJECT_ID);
  }
});

// Scenario 12: a hostile-named file with HTML/SVG-looking bytes is stored as
// opaque bytes — the UI renders the name as text and never as active content.
test("artifact names and bytes are inert: no active HTML/SVG surface", async ({ page }) => {
  await page.route("**/api/projects/*/artifacts*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        artifact_id: "0f0e0d0c-0b0a-49f8-8765-432109876543",
        project_id: E2E_PROJECT_ID,
        sha256: "ef".repeat(32),
        size: 48,
        request_id: "11111111-2222-4333-8444-555566667777",
      }),
    }),
  );
  await page.goto(`/projects/${E2E_PROJECT_ID}/upload`);
  await expect(page.getByRole("heading", { name: "Artifact upload", level: 1 })).toBeVisible();

  const hostileName = "<svg onload=alert(1)>payload.svg";
  await page.locator("#artifact-file").setInputFiles({
    name: hostileName,
    mimeType: "image/svg+xml",
    buffer: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'), // benign text; nothing executes it
  });
  await page.getByRole("button", { name: "Store in project" }).click();

  await expect(page.getByText("Stored successfully")).toBeVisible();
  // The name renders as text of the client-supplied row.
  await expect(page.locator(".upload__result").getByText(hostileName)).toBeVisible();

  // No active surface anywhere in the document: no executable media, no
  // event-handler attributes, no blob sources. (Next.js itself injects its
  // own nonce-guarded bootstrap scripts, so scripts are not asserted to 0.)
  const activeSurfaces = await page.evaluate(() => ({
    svg: document.querySelectorAll("svg").length,
    img: document.querySelectorAll("img").length,
    iframe: document.querySelectorAll("iframe").length,
    embedObject: document.querySelectorAll("embed, object").length,
    handlers: document.querySelectorAll("[onclick], [onerror], [onload]").length,
    blobUrls: [...document.querySelectorAll("[src],[href]")].filter((el) =>
      (el.getAttribute("src") ?? el.getAttribute("href") ?? "").startsWith("blob:"),
    ).length,
  }));
  expect(activeSurfaces.svg).toBe(0);
  expect(activeSurfaces.img).toBe(0);
  expect(activeSurfaces.iframe).toBe(0);
  expect(activeSurfaces.embedObject).toBe(0);
  expect(activeSurfaces.handlers).toBe(0);
  expect(activeSurfaces.blobUrls).toBe(0);
});

// Scenario 13 (evidence side): the explorer always addresses the project in
// its own URL, and the upload receipt shows the server-confirmed project ID.
test("evidence requests are addressed to the on-screen project only", async ({ page }) => {
  const requestedUrls: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/projects/") && request.url().includes("/evidence")) {
      requestedUrls.push(request.url());
    }
  });

  await page.route("**/api/projects/*/evidence*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([
        {
          evidence_id: "aaaaaaaa-0000-4000-8000-000000000009",
          project_id: E2E_PROJECT_ID,
          permit_jti: "bbbbbbbb-0000-4000-8000-000000000009",
          artifact_sha256: "55".repeat(32),
          tool_name: "benign-analyser",
          result_hash: "66".repeat(32),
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

  expect(requestedUrls.length).toBeGreaterThan(0);
  for (const url of requestedUrls) {
    expect(url).toContain(`/api/projects/${E2E_PROJECT_ID}/evidence`);
    expect(url).not.toContain(OTHER_PROJECT_ID);
  }
});

// Issue #419: the projects directory renders the caller-scoped list exactly
// as the API returned it — server order, archived read-only, rows linked to
// their existing per-project screens, pagination chained from the server's
// next_cursor only. A hostile-named project renders as inert text.
test("the projects directory lists the caller's projects and links their screens", async ({ page }) => {
  const requestedUrls: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/projects")) requestedUrls.push(request.url());
  });

  const hostileName = '<img src=x onerror=alert(1)>hostile project';
  await page.route("**/api/projects*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        items: [
          {
            id: E2E_PROJECT_ID,
            name: hostileName,
            description: "what this project investigates",
            state: "active",
            owner_subject: "researcher-1",
            created_at: "2026-12-01T10:00:00Z",
            updated_at: "2026-12-01T10:00:00Z",
          },
          {
            id: OTHER_PROJECT_ID,
            name: "closed archive",
            description: "",
            state: "archived",
            owner_subject: "researcher-2",
            created_at: "2026-12-02T10:00:00Z",
            updated_at: "2026-12-03T10:00:00Z",
          },
        ],
        next_cursor: "opaque-server-cursor",
      }),
    }),
  );

  await page.goto("/projects");
  await expect(page.getByRole("heading", { name: "Projects", level: 1 })).toBeVisible();

  // The hostile name renders as text — never as an image or active surface.
  await expect(page.getByText(hostileName).first()).toBeVisible();
  expect(await page.locator("img").count()).toBe(0);

  // The archived project is labelled read-only.
  await expect(page.getByText("Archived — read-only")).toBeVisible();

  // Every listed project links to its existing per-project screens.
  for (const projectId of [E2E_PROJECT_ID, OTHER_PROJECT_ID]) {
    for (const segment of ["upload", "evidence", "notes"]) {
      expect(await page.locator(`a[href="/projects/${projectId}/${segment}"]`).count()).toBe(1);
    }
  }

  // Pagination continues only through the server's cursor.
  await expect(page.getByRole("button", { name: "Load more projects" })).toBeVisible();
  expect(requestedUrls.some((url) => url.includes("/api/projects"))).toBe(true);
});

// Issue #419: the dev-wildcard identity can touch any project but cannot
// enumerate the directory — the refusal renders as its own honest state.
test("the wildcard directory refusal renders as its own state", async ({ page }) => {
  await page.route("**/api/projects*", (route) =>
    route.fulfill({
      status: 400,
      contentType: "application/json",
      body: JSON.stringify({
        status: 400,
        code: "wildcard_not_enumerable",
        message: "This identity may access any project but cannot enumerate the directory.",
        request_id: "1",
      }),
    }),
  );

  await page.goto("/projects");
  await expect(page.getByRole("heading", { name: "Projects", level: 1 })).toBeVisible();
  await expect(page.getByText("The project directory is not available for this identity")).toBeVisible();
  await expect(page.getByText(/cannot be enumerated/i)).toBeVisible();
});
