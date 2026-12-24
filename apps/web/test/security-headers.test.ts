// Security-header guard (issue #305, continuing #91). The CSP is minted per
// request in src/middleware.ts because Next.js stamps its per-request inline
// bootstrap scripts with the nonce from that header. These tests pin the
// guarantees that matter: no unsafe-inline/eval, strict-dynamic + nonce,
// the hardening directives stay, the layout's theme script carries the nonce
// from the shared constant, and no second CSP exists to conflict with it.
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { match, strictEqual } from "node:assert";

const middlewareSource = readFileSync(new URL("../src/middleware.ts", import.meta.url), "utf8");
const configSource = readFileSync(new URL("../next.config.mjs", import.meta.url), "utf8");
const layoutSource = readFileSync(new URL("../src/app/layout.tsx", import.meta.url), "utf8");
const themeSource = readFileSync(new URL("../src/lib/theme.ts", import.meta.url), "utf8");

describe("CSP middleware (issue #305)", () => {
  it("builds the script policy from a per-request nonce with strict-dynamic", () => {
    const scriptDirective = /`script-src '[^`]*'`/.exec(middlewareSource)?.[0] ?? "";
    match(scriptDirective, /script-src 'self' 'nonce-\$\{nonce\}' 'strict-dynamic'/);
    strictEqual(scriptDirective.includes("unsafe-"), false);
  });

  it("keeps the hardening directives", () => {
    for (const directive of [
      "default-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "font-src 'self'",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ]) {
      if (!middlewareSource.includes(`"${directive}"`)) {
        throw new Error(`middleware.ts lost the directive: ${directive}`);
      }
    }
  });

  it("puts the CSP on the response and forwards the nonce to rendering", () => {
    match(middlewareSource, /response\.headers\.set\("Content-Security-Policy", csp\)/);
    match(middlewareSource, /requestHeaders\.set\("x-nonce", nonce\)/);
    if (!middlewareSource.includes('matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"]')) {
      throw new Error("middleware matcher must skip immutable static assets");
    }
  });

  it("declares no static CSP that would conflict with the nonce header", () => {
    strictEqual(configSource.includes("Content-Security-Policy"), false);
  });

  it("denies every sensitive browser capability statically (issue #314)", () => {
    // Static, not middleware: the header must also cover /_next/static
    // responses the middleware matcher skips.
    const directive = /"Permissions-Policy",\s*\n?\s*value:\s*\n?\s*"([^"]+)"/.exec(configSource)?.[1] ?? "";
    for (const feature of [
      "camera=()",
      "microphone=()",
      "geolocation=()",
      "payment=()",
      "usb=()",
      "serial=()",
      "bluetooth=()",
      "midi=()",
      "accelerometer=()",
      "gyroscope=()",
      "interest-cohort=()",
    ]) {
      if (!directive.includes(feature)) {
        throw new Error(`Permissions-Policy lost the feature: ${feature}`);
      }
    }
    // Deny-only policy: no feature is granted to any origin.
    match(directive, /^(\w[\w-]*=\(\)(, )?)+$/);
  });

  it("renders the theme initializer from the shared constant with the nonce", () => {
    match(layoutSource, /<script nonce=\{nonce\} dangerouslySetInnerHTML=\{\{ __html: THEME_INIT_SCRIPT \}\}/);
    // The raw script text lives only in src/lib/theme.ts.
    strictEqual(layoutSource.includes("localStorage.getItem"), false);
    match(themeSource, /THEME_INIT_SCRIPT\s*=\s*'/);
  });

  it("keeps the init script a pure pre-paint preference reader", () => {
    // It must only act on an explicitly stored value; the dark default is
    // CSS (`:root`), never a JS decision.
    const literal = /THEME_INIT_SCRIPT\s*=\s*'([^']+)'/.exec(themeSource)?.[1] ?? "";
    strictEqual(/if\(t==="light"\|\|t==="dark"\)/.test(literal), true);
    strictEqual(literal.includes("prefers-color-scheme"), false);
  });
});
