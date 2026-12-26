// Project-scoped research notes (issue #309).
//
// The notes contract is verified in services/api/src/rex_api/notes.py and
// generated into packages/typescript-sdk/src/generated/api.ts (Note, NoteIn,
// NotePage). The field names here are the contract's field names — the view
// renders the API's response, it does not reinterpret it. The list endpoint
// is keyset-paginated and ordered oldest first; that ordering is the server's
// documented behaviour, so this module preserves it exactly: no client-side
// sorting, no filtering that would imply a completeness the API does not
// promise. The only operations are the two the contract offers: list and
// create (reading one note adds nothing — the list already carries the full
// bodies).

/** The contract's `Note` (generated: packages/typescript-sdk/src/generated/api.ts). */
export type Note = {
  body: string;
  created_at: string;
  id: string;
  project_id: string;
};

/** The contract's `NoteIn`: the create body, 1–2000 characters. */
export type NoteIn = { body: string };

/** The contract's `NotePage`. */
export type NotePage = {
  items: Note[];
  /** Pass as `cursor` to get the next page; null on the last page. */
  next_cursor: string | null;
};

/** The contract's `NoteIn` bounds (notes.py: `Field(min_length=1, max_length=2000)`). */
export const NOTE_BODY_MIN_LENGTH = 1;
export const NOTE_BODY_MAX_LENGTH = 2000;

export type NoteListRow = {
  id: string;
  body: string;
  /** ISO timestamp as the server returned it; null when absent or unparseable. */
  createdAt: string | null;
};

/**
 * Map a page to display rows in the exact order the server returned. The UI
 * never re-sorts: oldest-first is the documented server behaviour.
 */
export function noteListRows(result: NotePage): NoteListRow[] {
  return result.items.map((item) => ({
    id: item.id,
    body: item.body,
    createdAt: formatCreatedAt(item.created_at),
  }));
}

/** ISO 8601 as returned by the API; anything else stays unclaimed (null). */
export function formatCreatedAt(createdAt: string | undefined): string | null {
  if (typeof createdAt !== "string" || createdAt.length === 0) return null;
  const date = new Date(createdAt);
  return Number.isNaN(date.getTime()) ? null : createdAt;
}

/**
 * Validate a composed note against the contract's `NoteIn` before anything
 * leaves the browser. Trimming is display hygiene: leading/trailing
 * whitespace is not note content. Anything the API would refuse with 422 is
 * refused here with a thrown error — the composer turns it into inline copy,
 * not a doomed request.
 */
export function validateNoteBody(raw: string): NoteIn {
  if (typeof raw !== "string") {
    throw new TypeError("A note is text.");
  }
  const body = raw.trim();
  if (body.length < NOTE_BODY_MIN_LENGTH) {
    throw new RangeError("A note cannot be empty.");
  }
  if (body.length > NOTE_BODY_MAX_LENGTH) {
    throw new RangeError(`A note is at most ${NOTE_BODY_MAX_LENGTH} characters.`);
  }
  return { body };
}

/**
 * The query for the next page, built only from the server's `next_cursor`.
 * No cursor means no next page — one is never fabricated.
 */
export function nextPageQuery(nextCursor: string | null | undefined): { cursor: string } | null {
  if (typeof nextCursor !== "string" || nextCursor.length === 0) return null;
  return { cursor: nextCursor };
}

export const NOTES_COPY = {
  emptyTitle: "No notes yet",
  emptyBody:
    "This project has no research notes. Notes are the analyst's working record for this project; the first one you add appears here.",
  listCaption: "Research notes for this project, oldest first, exactly as the API ordered them.",
  composerHint: "Up to 2000 characters.",
  composerLabel: "Add a note",
  composerAction: "Add note",
  composerFailed: "The note was not added.",
  addedNotice: "Note added.",
} as const;
