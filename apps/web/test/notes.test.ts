// Notes integration tests (issue #309): the project-scoped research notes
// view consumes the existing API contract exactly as generated —
// packages/typescript-sdk/src/generated/api.ts (Note, NoteIn, NotePage) and
// services/api/src/rex_api/notes.py. The view may only do what the contract
// does: list (keyset-paginated, oldest first), create (1–2000 chars), and
// render the states the API can produce. The server's ordering is the
// documented behaviour: no client-side sorting, no filtering, no fabrication.
import { describe, it } from "node:test";
import { deepEqual, match, strictEqual, throws } from "node:assert";

import {
  NOTE_BODY_MAX_LENGTH,
  NOTE_BODY_MIN_LENGTH,
  NOTES_COPY,
  type Note,
  type NoteIn,
  type NotePage,
  noteListRows,
  nextPageQuery,
  validateNoteBody,
} from "../src/lib/notes.ts";

function note(overrides: Partial<Note> = {}): Note {
  return {
    id: "aaaaaaaa-0000-4000-8000-000000000001",
    project_id: "7e57d004-2b97-0e25-a59e-00ddb1234567",
    body: "first observation",
    created_at: "2026-12-01T10:00:00Z",
    ...overrides,
  };
}

function page(overrides: Partial<NotePage> = {}): NotePage {
  return { items: [note()], next_cursor: null, ...overrides };
}

describe("notes contract types (issue #309)", () => {
  it("carries exactly the contract's fields, contract-named", () => {
    const record = note();
    deepEqual(Object.keys(record).toSorted(), ["body", "created_at", "id", "project_id"]);
    const body: NoteIn = { body: "text" };
    deepEqual(Object.keys(body), ["body"]);
    deepEqual(Object.keys(page()).toSorted(), ["items", "next_cursor"]);
  });
});

describe("note list rows (issue #309)", () => {
  it("maps the page to display rows in the exact server order", () => {
    const result = page({
      items: [
        note({ id: "aaaaaaaa-0000-4000-8000-000000000001", created_at: "2026-12-01T10:00:00Z", body: "alpha" }),
        note({ id: "aaaaaaaa-0000-4000-8000-000000000002", created_at: "2026-12-02T10:00:00Z", body: "beta" }),
        note({ id: "aaaaaaaa-0000-4000-8000-000000000003", created_at: "2026-12-03T10:00:00Z", body: "gamma" }),
      ],
    });
    const rows = noteListRows(result);
    strictEqual(rows.length, 3);
    deepEqual(
      rows.map((row) => row.id),
      ["aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002", "aaaaaaaa-0000-4000-8000-000000000003"],
    );
    deepEqual(
      rows.map((row) => row.body),
      ["alpha", "beta", "gamma"],
    );
  });

  it("renders timestamps as returned; an absent/invalid one stays unclaimed", () => {
    const rows = noteListRows(page({ items: [note({ created_at: "2026-12-01T10:00:00Z" })] }));
    strictEqual(rows[0].createdAt, "2026-12-01T10:00:00Z");
    strictEqual(noteListRows(page({ items: [note({ created_at: undefined as unknown as string })] }))[0].createdAt, null);
    strictEqual(noteListRows(page({ items: [note({ created_at: "not-a-date" })] }))[0].createdAt, null);
  });

  it("returns an empty row list for an empty page", () => {
    deepEqual(noteListRows(page({ items: [] })), []);
  });
});

describe("note body validation (issue #309: the contract's NoteIn)", () => {
  it("accepts 1..2000 characters and returns the contract body shape", () => {
    deepEqual(validateNoteBody("observation"), { body: "observation" });
    deepEqual(validateNoteBody(" x "), { body: "x" }, "surrounding whitespace is not part of the note");
    strictEqual(validateNoteBody("a".repeat(NOTE_BODY_MAX_LENGTH)).body.length, 2000);
  });

  it("refuses the empty note and the too-long note before any network call", () => {
    throws(() => validateNoteBody(""), /empty/i);
    throws(() => validateNoteBody("   "), /empty/i);
    throws(() => validateNoteBody("a".repeat(NOTE_BODY_MAX_LENGTH + 1)), /2000/);
    throws(() => validateNoteBody(undefined as unknown as string), /text/i);
    throws(() => validateNoteBody(42 as unknown as string), /text/i);
  });

  it("exposes the contract bounds it enforces", () => {
    strictEqual(NOTE_BODY_MIN_LENGTH, 1);
    strictEqual(NOTE_BODY_MAX_LENGTH, 2000);
  });
});

describe("cursor chaining (issue #309: keyset pagination)", () => {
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

describe("notes copy (issue #309)", () => {
  it("has fixed empty-state and list copy with no internals", () => {
    match(NOTES_COPY.emptyTitle, /note/i);
    match(NOTES_COPY.emptyBody, /project/i);
    match(NOTES_COPY.listCaption, /oldest first/i);
    for (const value of Object.values(NOTES_COPY)) {
      strictEqual(/token|secret|storage|REX_/.test(value), false, `copy leaks internals: ${value}`);
    }
  });

  it("caps the visible counter at the contract limit in the composer", () => {
    match(NOTES_COPY.composerHint, /2000/);
  });
});
