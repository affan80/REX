// Orphaned-selector guard (issue #426). The dead-code audit cross-checks every
// top-level CSS rule in globals.css against the TSX/TS sources; the page card
// rules were leftovers of a pre-#308 overview design and were removed. This
// guard fails if any of them reappears without a source that uses it — the
// structural counterpart of the audit scan.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { strictEqual } from "node:assert";

const WEB_ROOT = new URL("../", import.meta.url).pathname;
const CSS = readFileSync(new URL("../src/app/globals.css", import.meta.url), "utf8");

const ORPHANS = [".page__card", ".page__card-title", ".page__card-note"];

function* sourceFiles(dir: string): Generator<string> {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) yield* sourceFiles(path);
    else if (/\.(ts|tsx)$/.test(entry)) yield path;
  }
}

describe("orphaned CSS selectors (issue #426)", () => {
  it("keeps the removed page-card rules out of the stylesheet", () => {
    for (const selector of ORPHANS) {
      strictEqual(CSS.includes(selector), false, `${selector} reappeared in globals.css`);
    }
  });

  it("keeps them out of every source file too (a rule is only dead when both sides agree)", () => {
    for (const path of sourceFiles(join(WEB_ROOT, "src"))) {
      const text = readFileSync(path, "utf8");
      for (const selector of ORPHANS) {
        strictEqual(text.includes(selector.replace(".", "")), false, `${selector} used in ${path}`);
      }
    }
  });
});
