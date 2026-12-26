// Projects directory guards (issue #419): the acceptance criteria as
// structural checks. Sources are read directly so a regression fails before
// any browser runs:
//   - project names/descriptions render as text, never as HTML (no injection
//     surface);
//   - the server's ordering is preserved (no client-side sort/reverse);
//   - the relay speaks exactly the verified contract (the one list operation;
//     create/edit/archive stay out of scope);
//   - the credential and every API detail stay server-side;
//   - pagination uses only the server's next_cursor within the contract's
//     bounds;
//   - no fabricated project records and no client-side authorization
//     decision;
//   - archived projects render read-only and every listed project links to
//     its existing per-project screens.
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { match, strictEqual } from "node:assert";

const PROJECT_SOURCES = [
  join(import.meta.dirname, "../src/components/projects/projects-directory.tsx"),
  join(import.meta.dirname, "../src/lib/projects.ts"),
  join(import.meta.dirname, "../src/app/api/projects/route.ts"),
];

describe("projects directory guards (issue #419)", () => {
  const sources = PROJECT_SOURCES.map((path) => ({ path, source: readFileSync(path, "utf8") }));

  it("renders project text as text only: no HTML injection surface anywhere", () => {
    for (const { path, source } of sources) {
      strictEqual(
        /dangerouslySetInnerHTML|innerHTML|insertAdjacentHTML|createContextualFragment|srcDoc/.test(source),
        false,
        `${path.split("/").pop()} must not inject HTML`,
      );
    }
  });

  it("does not client-side sort, reverse or filter the projects", () => {
    for (const { path, source } of sources) {
      for (const banned of [".sort(", ".toSorted(", ".reverse(", ".filter("]) {
        strictEqual(source.includes(banned), false, `${path.split("/").pop()} must not ${banned}`);
      }
    }
  });

  it("relays exactly the one contract operation against the contract path", () => {
    const route = sources[2].source;
    const fetchCalls = route.match(/await fetch\(`[^`]+`/g) ?? [];
    strictEqual(fetchCalls.length, 1, "the relay exposes exactly the list operation");
    for (const call of fetchCalls) {
      strictEqual(
        /\/v1\/projects/.test(call),
        true,
        `the relay call must target the projects path: ${call}`,
      );
    }
    // Out of scope (issue #419): no create/edit/archive UI, so no mutation
    // verb may exist in the relay.
    strictEqual(/method:\s*"POST"/.test(route), false, "the directory relay must not mutate");
    strictEqual(/method:\s*"PATCH"/.test(route), false, "the directory relay must not mutate");
    strictEqual(/method:\s*"DELETE"/.test(route), false, "the directory relay must not mutate");
  });

  it("keeps the API credential server-side and disables caching", () => {
    const route = sources[2].source;
    strictEqual(/process\.env\.REX_API_TOKEN/.test(route), true, "the relay reads the deployment credential server-side");
    strictEqual(/no-store/.test(route), true, "the directory must not be cached across identities");
    // The credential never reaches the client component or the lib.
    for (const { path, source } of sources.slice(0, 2)) {
      strictEqual(/REX_API_TOKEN|Bearer /.test(source), false, `${path.split("/").pop()} must not carry the credential`);
    }
  });

  it("forwards the contract's pagination parameters only", () => {
    const route = sources[2].source;
    strictEqual(/limit/.test(route), true, "the relay forwards limit");
    strictEqual(/cursor/.test(route), true, "the relay forwards the opaque cursor");
    strictEqual(/512/.test(route), true, "the cursor is capped at the contract's 512 chars");
    strictEqual(/100/.test(route), true, "the limit is capped at the contract's 100");
  });

  it("invents no project records and no fake directory", () => {
    for (const { path, source } of sources) {
      strictEqual(/PROJECTS\s*=\s*\[/.test(source), false, `${path.split("/").pop()} must not hardcode project records`);
      strictEqual(/fake-project/i.test(source), false, `${path.split("/").pop()} must not fabricate records`);
    }
  });

  it("makes no client-side authorization decision (the API owns 401/403)", () => {
    // 403 is a first-class state: the component renders the classified
    // failure, it never decides access by itself.
    const component = sources[0].source;
    strictEqual(/classifyFailure|StateMessage/.test(component), true, "failures render through the #315 classifier");
    for (const { path, source } of sources) {
      strictEqual(/isAdmin|userCan|canEdit|role\s*===/.test(source), false, `${path.split("/").pop()} must not decide authorization`);
    }
  });

  it("renders the dev-wildcard refusal honestly, not as generic breakage", () => {
    const failures = readFileSync(join(import.meta.dirname, "../src/lib/failures.ts"), "utf8");
    strictEqual(/wildcard_not_enumerable/.test(failures), true, "failures.ts classifies the wildcard refusal");
    strictEqual(/"wildcard"/.test(failures), true, "the wildcard refusal is its own classified kind");
    // The relay forwards the upstream error code so the classifier can see it.
    const route = sources[2].source;
    strictEqual(/code/.test(route), true, "the relay forwards the upstream code");
    const component = sources[0].source;
    match(component, /classifyFailure|failure=/, "the directory hands failures to the classifier");
  });

  it("renders archived projects read-only and links every project to its screens", () => {
    const component = sources[0].source;
    const lib = sources[1].source;
    match(component, /archivedBadge/, "archived rows carry the read-only badge");
    match(lib, /read-only/i, "the archived copy says read-only");
    // Rows link through the shared screen registry; the registry names the
    // existing per-project screens the directory links to.
    match(component, /\/projects\/\$\{row\.id\}\/\$\{link\.segment\}/, "rows link via the screen registry");
    for (const segment of ["upload", "evidence", "notes"]) {
      match(lib, new RegExp(`segment: "${segment}"`), `the registry names the ${segment} screen`);
    }
  });

  it("chains pagination only from the server's next_cursor", () => {
    const lib = sources[1].source;
    const component = sources[0].source;
    match(lib, /next_cursor/, "the lib speaks the contract's next_cursor");
    match(component, /nextCursor/, "the component tracks the server's next page marker");
    strictEqual(/"cursor"\s*:\s*["'`]/.test(component), false, "no cursor is ever hardcoded");
  });
});
