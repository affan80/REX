# Accessibility and responsive QA baseline (issue #316)

Status: automated baseline implemented on `dev` (Wave 5 of #323). Automated checks run in the
existing Playwright suite (`apps/web/e2e/accessibility.spec.ts`) and therefore in CI; no screenshot
snapshots — every assertion is semantic or computed-style, per the issue's determinism handoff.

## Automated coverage

| Area | What runs | Where |
|---|---|---|
| Automated a11y audit | `@axe-core/playwright` 4.14.1 (pinned, MPL-2.0, dev-only) scanning WCAG 2.0/2.1 A+AA; critical and serious findings fail the suite | `accessibility.spec.ts` scans: landing (dark + light), overview, artifact upload, evidence (populated fixture), not-found |
| Keyboard: skip link | Tab reaches the skip link first, Enter moves focus to `#shell-main` | `accessibility.spec.ts` |
| Keyboard: visible focus | The focused element carries a non-zero computed outline (#305 focus-ring tokens) | `accessibility.spec.ts` |
| Keyboard: drawer focus flow | Opening the drawer moves focus into the nav; Escape closes it and returns focus to the trigger (shell behaviour from #306, now regression-tested) | `accessibility.spec.ts` |
| Viewports | 1280×800 (desktop), 820×1180 (tablet), 390×844 (mobile): no critical horizontal overflow on `/`, `/overview`, upload, evidence | `accessibility.spec.ts` |
| Tables | The evidence table renders full 64-char hashes with `overflow-wrap: anywhere`; cell and page overflow stay ≤ tolerance | `accessibility.spec.ts` |
| Reduced motion | `prefers-reduced-motion: reduce` disables the decorative drawer transition (CSS guard in `globals.css`; computed-style E2E assertion) | `accessibility.spec.ts` |
| Theme contrast (tokens) | Dark/light token contrast unit tests from #305 (`test/tokens.test.ts`) | unit suite |

## Manual checks (not reliably automatable — run before a release)

1. **Screen-reader pass (NVDA on Windows/Firefox, VoiceOver on macOS/Safari):** the workspace shell
   announces navigation landmarks, the skip link, drawer open/close, and the evidence table caption;
   live regions announce loading and status changes (overview health panel, upload progress) without
   spamming.
2. **Full keyboard walkthrough with a visible focus indicator at 200% zoom:** tab order stays
   logical on every screen, no keyboard trap inside the drawer or inspector, focus returns to the
   trigger when overlays close from any open state (the automated test covers the Escape path).
3. **Colour-perception check of status cues:** ready/not-ready/unreachable/planned states carry
   text labels and borders, not just hue (automated axe covers contrast, not semantics of colour
   choice).
4. **Real-device spot check:** drawer gesture, drag-and-drop upload with touch, and copy controls'
   clipboard behaviour on iOS Safari (the Clipboard API differs per platform; the UI must show the
   honest "Copy failed" path, which is unit-tested logic).

## Dependency note

`@axe-core/playwright` 4.14.1 is pinned exact, licences MPL-2.0, is a `devDependency` used only by
the E2E suite, and passes the workspace supply-chain policy (`minimumReleaseAge`, `no-downgrade`).
No other dependency changed.

## Fixes found by this baseline (#316)

1. **Drawer focus return was broken** — the Escape handler dereferenced a ref to the drawer trigger
   while it was unmounted (the topbar renders the close control when the drawer is open), so focus
   fell to `<body>`. The shell now flags the Escape path and returns focus to the remounted trigger
   in a post-commit effect ([`app-shell.tsx`](../../apps/web/src/components/shell/app-shell.tsx)),
   regression-tested.
2. **Topbar overflow on narrow screens** — the breadcrumb trail (containing a project UUID) could
   not shrink, pushing the fixed-width actions 70 px past a 390 px viewport. The trail now shrinks
   with ellipsis (`min-width: 0`, `text-overflow`) while keeping the full text in the accessibility
   tree ([`globals.css`](../../apps/web/src/app/globals.css)).
