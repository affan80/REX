// Upload safety guards (issue #310 security requirements): the browser side
// of the intake must never parse, preview, render or execute artifact
// content, and the internal storage key must never reach it. These checks
// read the sources directly, so a regression fails before any browser runs.
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { strictEqual } from "node:assert";

const UPLOAD_SOURCES = [
  join(import.meta.dirname, "../src/components/artifacts/upload-panel.tsx"),
  join(import.meta.dirname, "../src/components/artifacts/upload-receipt.tsx"),
  join(import.meta.dirname, "../src/lib/artifact-upload.ts"),
  join(import.meta.dirname, "../src/app/api/projects/[projectId]/artifacts/route.ts"),
];

const UPLOAD_CSS_PATH = join(import.meta.dirname, "../src/app/globals.css");
const UPLOAD_CSS = readFileSync(UPLOAD_CSS_PATH, "utf8");

describe("upload safety (issue #310)", () => {
  it("contains no preview or execution surface for artifact content", () => {
    for (const path of UPLOAD_SOURCES) {
      const source = readFileSync(path, "utf8");
      for (const forbidden of [
        "createObjectURL",
        "URL.createObjectURL",
        "dangerouslySetInnerHTML",
        "innerHTML",
        "<img",
        "<iframe",
        "<embed",
        "<object",
        "<svg",
        "new Worker",
        "eval(",
        "import(",
      ]) {
        strictEqual(source.includes(forbidden), false, `${path.split("/").pop()} must not contain ${forbidden}`);
      }
    }
  });

  it("never exposes the storage key to the browser", () => {
    const panel = readFileSync(UPLOAD_SOURCES[0], "utf8");
    const receipt = readFileSync(UPLOAD_SOURCES[1], "utf8");
    const lib = readFileSync(UPLOAD_SOURCES[2], "utf8");
    // The lib knows the field exists (to strip it); the panel and the receipt
    // never reference it.
    strictEqual(lib.includes("storage_key"), true, "the lib must know the field exists (to strip it)");
    strictEqual(/storage_key/.test(panel), false, "the panel must never touch the storage key");
    strictEqual(/storage_key/.test(receipt), false, "the receipt must never touch the storage key");
  });

  it("keeps the upload view styled with theme tokens only", () => {
    // Cut past the header comment first (an issue reference like "#310" is
    // not a color), then strip remaining comments before scanning.
    const headerAt = UPLOAD_CSS.indexOf("Artifact upload (issue #310)");
    const sectionStart = UPLOAD_CSS.indexOf("*/", headerAt) + 2;
    const section = UPLOAD_CSS.slice(sectionStart).replace(/\/\*[\s\S]*?\*\//g, "");
    strictEqual(/#[0-9a-fA-F]{3,8}\b/.test(section), false, "no hex colors in the upload section");
    strictEqual(/rgba?\(/.test(section), false, "no rgb() colors in the upload section");
  });

  it("renders the filename as data, never as a link or code surface", () => {
    const panel = readFileSync(UPLOAD_SOURCES[0], "utf8");
    // No href construction from the filename anywhere in the panel.
    strictEqual(/href=\{/.test(panel), false, "no dynamic href in the upload panel");
    // The download attribute and blob URLs are absent (would enable local
    // re-opening of hostile content).
    strictEqual(panel.includes("download"), false, "no download affordance in the upload panel");
  });
});
