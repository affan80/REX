// Browser E2E config for the web app (issue #30). CI owns the server lifecycle: it builds the
// app, starts `next start` with a fake OIDC issuer path and points REX_WEB_E2E_BASE_URL here, so
// the tests never download or manage servers themselves.
import { defineConfig, devices } from "@playwright/test";

const baseURL = process.env.REX_WEB_E2E_BASE_URL || "http://127.0.0.1:3100";

export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  use: {
    baseURL,
    trace: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
