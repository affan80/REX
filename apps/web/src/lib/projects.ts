// The projects directory (issue #419).
//
// The contract is verified in services/api/src/rex_api/projects.py and
// generated into packages/typescript-sdk/src/generated/api.ts (Project,
// ProjectPage). The field names here are the contract's field names — the
// view renders the API's response, it does not reinterpret it. The list
// endpoint is keyset-paginated and ordered oldest first ((created_at, id)
// per list_projects); that ordering is the server's documented behaviour, so
// this module preserves it exactly: no client-side sorting, no filtering
// that would imply a completeness the API does not promise. The only
// operation is the one the contract offers to this screen: the caller-scoped
// list. Create/edit/archive and membership management are separate screens
// that do not exist yet (the issue's out-of-scope list).

/** The contract's `Project` (generated: packages/typescript-sdk/src/generated/api.ts). */
export type Project = {
  id: string;
  name: string;
  description: string;
  state: string;
  owner_subject: string;
  created_at: string;
  updated_at: string;
};

/** The contract's `ProjectPage`. */
export type ProjectPage = {
  items: Project[];
  /** Pass as `cursor` to get the next page; null on the last page. */
  next_cursor: string | null;
};

/**
 * The only project state that restricts anything: projects.py archives a
 * project by flipping the row's state to this literal, and every write path
 * refuses with 409 afterwards. Nothing else is claimed about other values —
 * the state renders as returned.
 */
export const PROJECT_STATE_ARCHIVED = "archived";

/** True only for the server's literal archived state. */
export function isArchivedState(state: string | undefined): boolean {
  return state === PROJECT_STATE_ARCHIVED;
}

export type ProjectRow = {
  id: string;
  name: string;
  description: string;
  /** The state exactly as the server returned it. */
  state: string;
  /** True only for the archived state; archived projects render read-only. */
  archived: boolean;
  owner: string;
  /** ISO timestamps as the server returned them; null when absent or unparseable. */
  createdAt: string | null;
  updatedAt: string | null;
};

/**
 * Map a page to display rows in the exact order the server returned. The UI
 * never re-sorts: oldest-first is the documented server behaviour.
 */
export function projectRows(result: ProjectPage): ProjectRow[] {
  return result.items.map((item) => ({
    id: item.id,
    name: item.name,
    description: item.description,
    state: item.state,
    archived: isArchivedState(item.state),
    owner: item.owner_subject,
    createdAt: formatTimestamp(item.created_at),
    updatedAt: formatTimestamp(item.updated_at),
  }));
}

/** ISO 8601 as returned by the API; anything else stays unclaimed (null). */
export function formatTimestamp(timestamp: string | undefined): string | null {
  if (typeof timestamp !== "string" || timestamp.length === 0) return null;
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? null : timestamp;
}

/**
 * The query for the next page, built only from the server's `next_cursor`.
 * No cursor means no next page — one is never fabricated.
 */
export function nextPageQuery(nextCursor: string | null | undefined): { cursor: string } | null {
  if (typeof nextCursor !== "string" || nextCursor.length === 0) return null;
  return { cursor: nextCursor };
}

/** The per-project screens that exist today; every row links to all of them. */
export const PROJECTS_COPY = {
  emptyTitle: "No projects yet",
  emptyBody:
    "This identity has no accessible projects. Projects you create or are invited into appear here, exactly as the API returns them.",
  listCaption: "Projects this identity can access, oldest first, exactly as the API ordered them.",
  archivedBadge: "Archived — read-only",
  notReturned: "Not returned",
  loadMore: "Load more projects",
  loadMoreFailed: "Could not load more projects. The loaded projects are still here.",
  projectLinks: [
    { label: "Upload", segment: "upload" },
    { label: "Evidence", segment: "evidence" },
    { label: "Notes", segment: "notes" },
  ],
} as const;
