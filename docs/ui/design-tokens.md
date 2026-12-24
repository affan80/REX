# REX design tokens and theming (UI)

Status: implementation notes for the token/theme layer built in #305. The tokens live in
[`apps/web/src/app/globals.css`](../../apps/web/src/app/globals.css); the runtime helpers live in
[`apps/web/src/lib/theme.ts`](../../apps/web/src/lib/theme.ts). This page is the short manual for
using them; the numeric accessibility guarantees are enforced by
[`apps/web/test/tokens.test.ts`](../../apps/web/test/tokens.test.ts), not by this document.

## How theming works

1. **Dark is the default and needs no JavaScript.** The `:root` block in `globals.css` *is* the dark
   theme (`color-scheme: dark` included).
2. **Light is one attribute away.** `[data-theme="light"]` on `<html>` overrides the colour tokens.
   Nothing else in the file branches on the theme.
3. **A nonce'd init script re-applies the stored choice before first paint.** It is rendered by
   [`src/app/layout.tsx`](../../apps/web/src/app/layout.tsx) as the first element of `<body>` from the
   shared constant `THEME_INIT_SCRIPT`, carrying the per-request nonce minted by
   [`src/middleware.ts`](../../apps/web/src/middleware.ts). The middleware is where the CSP lives:
   Next.js App Router streams its RSC payload through per-request inline scripts whose content cannot
   be hashed ahead of time, so the documented nonce pattern is the only way to let the page's own
   scripts run while still refusing everything else (`script-src 'self' 'nonce-…' 'strict-dynamic'`,
   no `unsafe-inline`, no `unsafe-eval`). Static headers that need no nonce (X-Frame-Options,
   X-Content-Type-Options, Referrer-Policy) stay in [`next.config.mjs`](../../apps/web/next.config.mjs).
   [`test/security-headers.test.ts`](../../apps/web/test/security-headers.test.ts) pins these
   properties.
4. **The toggle** ([`src/components/theme-toggle.tsx`](../../apps/web/src/components/theme-toggle.tsx))
   flips the attribute and stores only the appearance preference under `localStorage["rex.theme"]`
   (`"dark"` or `"light"`). Nothing else is persisted — no credentials, no tokens. If storage is
   unavailable the switch still works for the current view.
5. **No theme provider and no dependency.** CSS custom properties plus one attribute cover it; a
   provider would add client JS for what the cascade already does.

## Using the tokens

- Colour: only semantic names — `--rex-color-bg`, `--rex-color-surface-1..3`, `--rex-color-border`,
  `--rex-color-text{,-secondary,-muted}`, `--rex-color-accent`, `--rex-color-ai` (AI-derived content),
  `--rex-color-{success,warning,danger}`. Never a raw hex in a component: a component that hard-codes a
  dark colour breaks the light theme by definition.
- Text values may land on any surface, so every text token (including accent and status colours used as
  text) holds **>= 4.5:1 against all four surfaces of both themes**; the focus ring holds **>= 3:1**
  everywhere. The unit test recomputes WCAG contrast from the CSS and fails on any regression.
- Typography: `--rex-font-ui` for interface text, `--rex-font-mono` for hashes, ids, timestamps and
  other technical values; sizes `--rex-text-{xs,sm,body,section,page}` (11/12/14/17/26 px, per the
  #305 scale: metadata 11–12, body 13–14, sections 16–18, page titles 24–28).
- Spacing `--rex-space-1..8` (4/8/12/16/24/32/48/64 px), radii `--rex-radius-{sm,md,lg}`
  (4/8/12 px), focus ring `--rex-focus-ring-{color,width,offset}` with one global `:focus-visible`
  rule.
- No glows, gradients or decorative shadows: the CSS defines none, and the test rejects `box-shadow`.

## Why no font dependency (yet)

The intended face is Geist, but the `geist` package declares **OFL-1.1**, which is not on the
repository's approved licence allowlist
([`.github/dependency-review-config.yml`](../../.github/dependency-review-config.yml)), and changing
that file requires an owner-approved PR. The tokens therefore ship system font stacks (zero
dependencies, deterministic builds, `font-src 'self'` untouched). When the owner approves OFL-1.1,
add `geist` (the release current at the time of writing is `1.10.0`, exact-pinned) and map
`GeistSans.variable` / `GeistMono.variable` onto `--rex-font-ui` / `--rex-font-mono` in
`layout.tsx`; nothing else changes.
