// CSP middleware for REX web (issue #305, pattern from the Next.js CSP guide).
//
// Why middleware and not static headers: Next.js App Router streams its RSC
// payload through per-request inline <script> tags, so their content changes
// on every request and cannot be allow-listed by hash. A nonce CSP set here is
// read back by Next, which stamps the same nonce onto every script it injects;
// the theme initializer (layout.tsx) gets the nonce the same way. Responses
// therefore run only scripts that were part of the rendered page — no
// unsafe-inline, no unsafe-eval, no hash bookkeeping.
//
// The other security headers (X-Frame-Options and friends) stay in
// next.config.mjs: they are static and also cover /_next/static assets that
// this matcher skips.

import { NextResponse, type NextRequest } from "next/server";

export function middleware(request: NextRequest) {
  // Web Crypto is available in the middleware runtime; Buffer is polyfilled.
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");

  const csp = [
    "default-src 'self'",
    // strict-dynamic: browsers that support it ignore 'self' and hashes and
    // trust only scripts introduced by nonce-carrying scripts — exactly the
    // Next.js bootstrap chain. Older browsers fall back to 'self'.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  // Everything that renders a page or a route handler, except immutable
  // static assets (they carry no executable inline content).
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
