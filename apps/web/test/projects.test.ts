// Projects directory tests (issue #419): the directory screen consumes the
// authoritative caller-scoped project list exactly as the contract defines
// it — packages/typescript-sdk/src/generated/api.ts (Project, ProjectPage)
// and services/api/src/rex_api/projects.py. The view may only do what the
// contract does: list (keyset-paginated, oldest first) and link each project
// to its existing per-project screens. The server's ordering is the
// documented behaviour: no client-side sorting, no filtering, no fabrication.
import { describe, it } from "node:test";
import { deepEqual, match, strictEqual } from "node:assert";

import {
  PROJECTS_COPY,
  type Project,
  type ProjectPage,
  isArchivedState,
  nextPageQuery,
  projectRows,
} from "../src/lib/projects.ts";

function project(overrides: Partial<Project> = {}): Project {
  return {
    id: "aaaaaaaa-0000-4000-8000-000000000001",
    name: "first project",
    description: "what this project investigates",
    state: "active",
    owner_subject: "researcher-1",
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-01T10:00:00Z",
    ...overrides,
  };
}

function page(overrides: Partial<ProjectPage> = {}): ProjectPage {
  return { items: [project()], next_cursor: null, ...overrides };
}

describe("projects contract types (issue #419)", () => {
  it("carries exactly the contract's fields, contract-named", () => {
    const record = project();
    deepEqual(Object.keys(record).toSorted(), [
      "created_at",
      "description",
      "id",
      "name",
      "owner_subject",
      "state",
      "updated_at",
    ]);
    deepEqual(Object.keys(page()).toSorted(), ["items", "next_cursor"]);
  });
});

describe("project rows (issue #419)", () => {
  it("maps the page to display rows in the exact server order (oldest first)", () => {
    const result = page({
      items: [
        project({ id: "aaaaaaaa-0000-4000-8000-000000000001", created_at: "2026-12-01T10:00:00Z", name: "alpha" }),
        project({ id: "aaaaaaaa-0000-4000-8000-000000000002", created_at: "2026-12-02T10:00:00Z", name: "beta" }),
        project({ id: "aaaaaaaa-0000-4000-8000-000000000003", created_at: "2026-12-03T10:00:00Z", name: "gamma" }),
      ],
    });
    const rows = projectRows(result);
    strictEqual(rows.length, 3);
    deepEqual(
      rows.map((row) => row.id),
      ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002", "aaaaaaaa-0000-4000-8000-000000000003"],
    );
    deepEqual(
      rows.map((row) => row.name),
      ["alpha", "beta", "gamma"],
    );
    // The description and owner render as returned; nothing is invented.
    strictEqual(rows[0].description, "what this project investigates");
    strictEqual(rows[0].owner, "researcher-1");
  });

  it("marks exactly the archived state, and nothing else, as archived", () => {
    strictEqual(isArchivedState("archived"), true);
    strictEqual(isArchivedState("active"), false);
    strictEqual(isArchivedState("Archived"), false, "the state is the server's literal value");
    strictEqual(isArchivedState(""), false);
    strictEqual(isArchivedState(undefined as unknown as string), false);
  });

  it("renders timestamps as returned; an absent/invalid one stays unclaimed", () => {
    const rows = projectRows(page({ items: [project({ created_at: "2026-12-01T10:00:00Z" })] }));
    strictEqual(rows[0].createdAt, "2026-12-01T10:00:00Z");
    strictEqual(projectRows(page({ items: [project({ created_at: undefined as unknown as string })] }))[0].createdAt, null);
    strictEqual(projectRows(page({ items: [project({ created_at: "not-a-date" })] }))[0].createdAt, null);
    strictEqual(projectRows(page({ items: [project({ updated_at: undefined as unknown as string })] }))[0].updatedAt, null);
  });

  it("returns an empty row list for an empty page", () => {
    deepEqual(projectRows(page({ items: [] })), []);
  });
});

describe("cursor chaining (issue #419: keyset pagination)", () => {
  it("builds the next-page query from the server's next_cursor only", () => {
    deepEqual(nextPageQuery("opaque-cursor"), { cursor: "opaque-cursor" });
  });

  it("returns no query when the server says the page is the last", () => {
    deepEqual(nextPageQuery(null), null);
    deepEqual(nextPageQuery(undefined), null);
  });

  it("never fabricates a cursor", () => {
    strictEqual(nextPageQuery(""), null);
  });
});

describe("projects copy (issue #419)", () => {
  it("has fixed empty-state and list copy with no internals", () => {
    match(PROJECTS_COPY.emptyTitle, /project/i);
    match(PROJECTS_COPY.emptyBody, /project/i);
    match(PROJECTS_COPY.listCaption, /oldest first/i);
    match(PROJECTS_COPY.archivedBadge, /read-only/i);
    for (const value of Object.values(PROJECTS_COPY)) {
      if (typeof value !== "string") continue;
      strictEqual(/token|secret|storage|REX_/.test(value), false, `copy leaks internals: ${value}`);
    }
  });

  it("names the per-project screens every listed project links to", () => {
    deepEqual(PROJECTS_COPY.projectLinks, [
      { label: "Upload", segment: "upload" },
      { label: "Evidence", segment: "evidence" },
      { label: "Notes", segment: "notes" },
    ]);
  });
});
