// Theme token guard (issue #305). Parses `src/app/globals.css` and enforces,
// numerically, the accessibility claims the issue makes:
//   - every text token keeps >= 4.5:1 against EVERY surface it can sit on;
//   - accent/status/AI tokens used as text keep >= 4.5:1 on every surface;
//   - the focus ring keeps >= 3:1 on every surface;
//   - dark is the default (`:root`), light exists only under the override.
// If someone edits a colour, this fails before a browser test ever runs.
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { strictEqual } from "node:assert";

const CSS = readFileSync(new URL("../src/app/globals.css", import.meta.url), "utf8");

function block(selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`${escaped}\\s*\\{([^}]*)\\}`).exec(CSS);
  if (!match) throw new Error(`block not found in globals.css: ${selector}`);
  return match[1];
}

function token(blockBody: string, name: string): string {
  const match = new RegExp(`--rex-${name}\\s*:\\s*([^;]+)`).exec(blockBody);
  if (!match) throw new Error(`token --rex-${name} not found`);
  return match[1].trim();
}

function colorToken(blockBody: string, name: string): string {
  const match = new RegExp(`--rex-${name}\\s*:\\s*(#[0-9a-fA-F]{6})`).exec(blockBody);
  if (!match) throw new Error(`colour token --rex-${name} not found`);
  return match[1].toLowerCase();
}

function channel(value: number): number {
  // WCAG relative luminance transfer function.
  return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
}

function luminance(hex: string): number {
  const [r, g, b] = [0, 2, 4].map((i) => channel(parseInt(hex.slice(1 + i, 3 + i), 16) / 255));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(foreground: string, background: string): number {
  const [hi, lo] = [luminance(foreground), luminance(background)].toSorted((a, b) => b - a);
  return (hi + 0.05) / (lo + 0.05);
}

const darkRoot = block(":root");
const lightBlock = block('[data-theme="light"]');
// Comments may mention selectors or hex values; strip them before asserting.
const cssWithoutComments = CSS.replace(/\/\*[\s\S]*?\*\//g, "");

const themes = [
  {
    name: "dark",
    body: darkRoot,
    surfaces: ["#0b0d10", "#11151a", "#171d24", "#202833"],
  },
  {
    name: "light",
    body: lightBlock,
    surfaces: ["#f7f9fb", "#eef2f6", "#e4eaf0", "#d8e0e8"],
  },
];

describe("design tokens (issue #305)", () => {
  it("defines every semantic token the components consume", () => {
    const required = [
      "color-bg",
      "color-surface-1",
      "color-surface-2",
      "color-surface-3",
      "color-border",
      "color-text",
      "color-text-secondary",
      "color-text-muted",
      "color-accent",
      "color-ai",
      "color-success",
      "color-warning",
      "color-danger",
      "focus-ring-color",
      "font-ui",
      "font-mono",
      "space-1",
      "space-2",
      "space-3",
      "space-4",
      "space-5",
      "space-6",
      "space-7",
      "space-8",
      "radius-sm",
      "radius-md",
      "radius-lg",
      "text-xs",
      "text-sm",
      "text-body",
      "text-section",
      "text-page",
    ];
    for (const name of required) {
      token(darkRoot, name); // throws (and fails) when missing
    }
  });

  it("defaults to the dark theme and only overrides it for light", () => {
    strictEqual(colorToken(darkRoot, "color-bg"), "#0b0d10");
    strictEqual(colorToken(lightBlock, "color-bg"), "#f7f9fb");
    // The light selector is the only theme override in the file.
    const overrides = cssWithoutComments.match(/\[data-theme[^\]]*\]/g) ?? [];
    strictEqual(overrides.length, 1);
  });

  for (const theme of themes) {
    describe(`${theme.name} theme contrast`, () => {
      const surfaces = theme.surfaces;

      it("keeps body text readable (>= 4.5:1) on every surface", () => {
        for (const name of ["color-text", "color-text-secondary", "color-text-muted"]) {
          const foreground = colorToken(theme.body, name);
          for (const surface of surfaces) {
            const ratio = contrast(foreground, surface);
            if (ratio < 4.5) {
              throw new Error(`${name} ${foreground} on ${surface}: ${ratio.toFixed(2)}:1 < 4.5:1`);
            }
          }
        }
      });

      it("keeps accent and status values readable (>= 4.5:1) as text on every surface", () => {
        for (const name of [
          "color-accent",
          "color-ai",
          "color-success",
          "color-warning",
          "color-danger",
        ]) {
          const foreground = colorToken(theme.body, name);
          for (const surface of surfaces) {
            const ratio = contrast(foreground, surface);
            if (ratio < 4.5) {
              throw new Error(`${name} ${foreground} on ${surface}: ${ratio.toFixed(2)}:1 < 4.5:1`);
            }
          }
        }
      });

      it("keeps the focus ring visible (>= 3:1) on every surface", () => {
        const ring = colorToken(theme.body, "focus-ring-color");
        for (const surface of surfaces) {
          const ratio = contrast(ring, surface);
          if (ratio < 3) {
            throw new Error(`focus ring ${ring} on ${surface}: ${ratio.toFixed(2)}:1 < 3:1`);
          }
        }
      });
    });
  }

  it("does not define glows or decorative box shadows", () => {
    strictEqual(/box-shadow\s*:/.test(CSS), false);
  });
});
