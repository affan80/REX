// Evidence explorer guards (issue #312): read-only surface, honest signature
// semantics, server ordering. Sources are read directly so a regression
// fails before any browser runs.
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { strictEqual } from "node:assert";

const EVIDENCE_SOURCES = [
  join(import.meta.dirname, "../src/components/evidence/evidence-explorer.tsx"),
  join(import.meta.dirname, "../src/lib/evidence.ts"),
  join(import.meta.dirname, "../src/app/api/projects/[projectId]/evidence/route.ts"),
];

describe("evidence explorer guards (issue #312)", () => {
  const sources = EVIDENCE_SOURCES.map((path) => ({ path, source: readFileSync(path, "utf8") }));

  it("is read-only: no mutation call exists anywhere in the explorer", () => {
    for (const { path, source } of sources) {
      for (const verb of ["POST", "PUT", "PATCH", "DELETE"]) {
        strictEqual(source.includes(`"${verb}"`) || source.includes(`'${verb}'`), false, `${path.split("/").pop()} must not contain ${verb}`);
      }
      strictEqual(/method:\s*["'](POST|PUT|PATCH|DELETE)/.test(source), false, `${path.split("/").pop()} must not mutate`);
    }
  });

  it("never claims cryptographic verification", () => {
    for (const { path, source } of sources) {
      strictEqual(/state:\s*"verified"/.test(source), false, `${path.split("/").pop()} must not render a verified badge`);
    }
  });

  it("does not client-side sort the records", () => {
    const lib = sources[1].source;
    strictEqual(/\.sort\(/.test(lib), false, "the explorer must preserve server ordering");
    strictEqual(/\.toSorted\(/.test(lib), false, "the explorer must preserve server ordering");
    strictEqual(/\.reverse\(/.test(lib), false, "the explorer must preserve server ordering");
  });

  it("relays only GET requests with no body rewriting", () => {
    const route = sources[2].source;
    strictEqual(route.includes("method:"), false, "the evidence relay must be a plain GET handler");
    strictEqual(route.includes("request.body"), false, "the evidence relay must not read a body");
  });
});
