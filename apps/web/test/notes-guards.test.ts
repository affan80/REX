// Notes integration guards (issue #309): the acceptance criteria as
// structural checks. Sources are read directly so a regression fails before
// any browser runs:
//   - user text renders as text, never as HTML (no injection surface);
//   - the server's ordering is preserved (no client-side sort/reverse);
//   - the relays speak exactly the verified contract (notes list/create);
//   - the credential and every API detail stay server-side;
//   - no fabricated project identity anywhere (no fake selector, no
//     invented project records).
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { strictEqual } from "node:assert";

const NOTES_SOURCES = [
  join(import.meta.dirname, "../src/components/notes/notes-panel.tsx"),
  join(import.meta.dirname, "../src/lib/notes.ts"),
  join(import.meta.dirname, "../src/app/api/projects/[projectId]/notes/route.ts"),
];

describe("notes integration guards (issue #309)", () => {
  const sources = NOTES_SOURCES.map((path) => ({ path, source: readFileSync(path, "utf8") }));

  it("renders note text as text only: no HTML injection surface anywhere", () => {
    for (const { path, source } of sources) {
      strictEqual(
        /dangerouslySetInnerHTML|innerHTML|insertAdjacentHTML|createContextualFragment|srcDoc/.test(source),
        false,
        `${path.split("/").pop()} must not inject HTML`,
      );
    }
  });

  it("does not client-side sort, reverse or filter the notes", () => {
    for (const { path, source } of sources) {
      for (const banned of [".sort(", ".toSorted(", ".reverse(", ".filter("]) {
        strictEqual(source.includes(banned), false, `${path.split("/").pop()} must not ${banned}`);
      }
    }
  });

  it("relays only the two contract operations against the contract paths", () => {
    const route = sources[2].source;
    const fetchCalls = route.match(/await fetch\(`[^`]+`/g) ?? [];
    strictEqual(fetchCalls.length, 2, "the relay exposes exactly list + create");
    for (const call of fetchCalls) {
      strictEqual(
        /\/v1\/projects\/\$\{projectId\}\/notes/.test(call),
        true,
        `every relay call must target the notes path: ${call}`,
      );
    }
    strictEqual(/method:\s*"POST"/.test(route), true, "the create relay posts");
  });

  it("keeps the API credential server-side and disables caching", () => {
    const route = sources[2].source;
    strictEqual(/process\.env\.REX_API_TOKEN/.test(route), true, "the relay reads the deployment credential server-side");
    strictEqual(/no-store/.test(route), true, "notes must not be cached across project boundaries");
    // The credential never reaches the client component or the lib.
    for (const { path, source } of sources.slice(0, 2)) {
      strictEqual(/REX_API_TOKEN|Bearer /.test(source), false, `${path.split("/").pop()} must not carry the credential`);
    }
  });

  it("treats the URL project id as an untrusted locator (UUID-gated)", () => {
    const route = sources[2].source;
    strictEqual(/UUID_PATTERN/.test(route), true, "the relay must validate the project id shape");
  });

  it("validates the note body against the contract before forwarding", () => {
    const route = sources[2].source;
    strictEqual(/2000/.test(route), true, "the create relay must enforce the contract's 2000-char bound");
    strictEqual(/validateNoteBody/.test(route), true, "the create relay must use the contract validator");
  });

  it("invents no project records and no fake selector", () => {
    for (const { path, source } of sources) {
      strictEqual(/PROJECTS\s*=\s*\[/.test(source), false, `${path.split("/").pop()} must not hardcode project records`);
      strictEqual(/project-select|projectSelect|fake-project/i.test(source), false, `${path.split("/").pop()} must not fabricate a selector`);
    }
  });

  it("forwards the contract's pagination parameters only", () => {
    const route = sources[2].source;
    strictEqual(/limit/.test(route), true, "the list relay forwards limit");
    strictEqual(/cursor/.test(route), true, "the list relay forwards the opaque cursor");
    strictEqual(/512/.test(route), true, "the cursor is capped at the contract's 512 chars");
  });
});
