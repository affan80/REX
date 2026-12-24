# REX web security headers

Status: implemented across #305, #307 and #314. This page records every header the web app sets,
where it is set, why, and the assumptions a deployment must honour. The machine-enforced guarantees
live in [`apps/web/test/security-headers.test.ts`](../../apps/web/test/security-headers.test.ts)
(source level) and the browser E2E in [`apps/web/e2e/web.spec.ts`](../../apps/web/e2e/web.spec.ts)
(response level, including a representative blocked-behaviour test).

## Headers

| Header | Where | Value and rationale |
|---|---|---|
| `Content-Security-Policy` | [`src/middleware.ts`](../../apps/web/src/middleware.ts), per request | `default-src 'self'; script-src 'self' 'nonce-<per-request>' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` |
| `X-Frame-Options` | [`next.config.mjs`](../../apps/web/next.config.mjs), static | `DENY` — belt and braces beside `frame-ancestors 'none'` for legacy agents |
| `X-Content-Type-Options` | `next.config.mjs`, static | `nosniff` — responses are never MIME-sniffed into execution |
| `Referrer-Policy` | `next.config.mjs`, static | `strict-origin-when-cross-origin` — origins leak on cross-origin navigation, full URLs never |
| `Permissions-Policy` | `next.config.mjs`, static | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), midi=(), accelerometer=(), gyroscope=(), interest-cohort=()` — the workstation needs none of these; deny-only |

## Why the CSP looks like this

Next.js App Router streams its RSC payload through per-request inline `<script>` tags whose content
changes on every request, so a hash-based policy cannot cover them. The middleware therefore mints a
nonce per request; Next.js reads the CSP header and stamps the same nonce on every script it
injects, and the app's own scripts (the theme initializer) receive it explicitly. Browsers that
support `'strict-dynamic'` trust only nonce-carrying scripts, which is strictly tighter than a host
allow-list. The E2E blocked-behaviour test proves the policy actually blocks: an injected
nonce-less inline script raises a `script-src-elem` violation and never executes.

## The one relaxation (documented risk)

`style-src 'self' 'unsafe-inline'` is required by React's style attribute injection and Next.js's
CSS handling. Style-based exfiltration is mitigated by the CSP's connect/form restrictions and by
the app never interpolating untrusted data into styles; scripts remain nonce-only. Removing this
requires a build-time CSS extraction strategy that Next.js does not currently support without
regression; revisit when upgrading.

## Deployment assumptions

1. **Reverse proxies must not strip or rewrite** `Content-Security-Policy`, `Permissions-Policy`,
   `X-Frame-Options`, `X-Content-Type-Options` or `Referrer-Policy` on responses from the web app.
   Adding stricter headers at the proxy is fine; weakening them is not.
2. **The nonce requires per-request rendering.** Pages read the nonce via `headers()` and are
   therefore dynamically rendered; caching layers in front of the app must not cache page HTML
   across requests with different nonces (Next's own per-request rendering already guarantees this).
3. **`REX_OIDC_REDIRECT_URI` must match the browsing origin.** The session cookie is host-scoped;
   `next start` canonicalizes bound hosts (e.g. `127.0.0.1` → `localhost`), so a mismatch would
   split the cookie jar. This is the standard OIDC contract, not a special REX requirement.
4. **The OIDC redirect is a top-level navigation.** `frame-ancestors 'none'`, `form-action 'self'`
   and `connect-src 'self'` do not restrict navigations to the identity provider, so no wildcard
   allowances were needed for the flow (#307 keeps all provider traffic server-side except the
   authorization redirect).
5. **Backend gateway headers are out of scope here** — the API sets its own hardening
   ([`packages/service-kit`](../../packages/service-kit/src/rex_service_kit/app.py) HSTS middleware);
   this page covers the web app only.
