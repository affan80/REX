"use client";

// NotesPanel (issue #309): the project-scoped research notes view. The only
// network calls are the same-origin relays — list (GET) and create (POST) —
// the two operations the verified contract offers. The server's ordering is
// preserved exactly (oldest first, keyset pages appended in order; a created
// note is appended because it is the newest record the server knows). Every
// state the API can produce renders through the shared #315 primitives; the
// composer adds inline copy for the two failures the user can fix or act on
// (invalid body, archived project). Note text renders as text — React text
// nodes, no HTML surface anywhere.

import { useCallback, useEffect, useRef, useState } from "react";

import { StateMessage } from "@/components/states/state-message";
import { classifyFailure } from "@/lib/failures";
import {
  NOTE_BODY_MAX_LENGTH,
  NOTES_COPY,
  type Note,
  nextPageQuery,
  noteListRows,
  validateNoteBody,
} from "@/lib/notes";

type Load =
  | { kind: "loading" }
  | { kind: "ready"; notes: Note[]; nextCursor: string | null }
  | { kind: "empty" }
  | { kind: "failed"; status?: number; code?: string };

type ComposerFailure = { kind: "invalid-body"; detail: string } | { kind: "api"; status?: number; code?: string };

export function NotesPanel({ projectId }: { projectId: string }) {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadMoreFailed, setLoadMoreFailed] = useState(false);
  const [composerFailure, setComposerFailure] = useState<ComposerFailure | null>(null);
  const [added, setAdded] = useState(false);
  const [draft, setDraft] = useState("");
  const [creating, setCreating] = useState(false);
  // Guards against a stale response overwriting a newer one (e.g. the user
  // retargets the panel while a request is in flight): each fetch carries the
  // project id it was issued for.
  const requestProject = useRef(projectId);

  const refresh = useCallback(async () => {
    requestProject.current = projectId;
    setLoad({ kind: "loading" });
    setLoadMoreFailed(false);
    setComposerFailure(null);
    setAdded(false);
    try {
      const response = await fetch(`/api/projects/${projectId}/notes`, { cache: "no-store" });
      const body = (await response.json().catch(() => null)) as unknown;
      if (requestProject.current !== projectId) return;
      if (!response.ok) {
        const code = (body as { code?: string } | null)?.code;
        setLoad({ kind: "failed", status: response.status, code });
        return;
      }
      const result = asNotePage(body);
      if (!result) {
        setLoad({ kind: "failed" });
        return;
      }
      setLoad(result.notes.length === 0 ? { kind: "empty" } : { kind: "ready", ...result });
    } catch {
      if (requestProject.current !== projectId) return;
      setLoad({ kind: "failed" });
    }
  }, [projectId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const loadMore = useCallback(async () => {
    if (load.kind !== "ready") return;
    const query = nextPageQuery(load.nextCursor);
    if (!query) return;
    setLoadingMore(true);
    setLoadMoreFailed(false);
    try {
      const response = await fetch(`/api/projects/${projectId}/notes?${new URLSearchParams(query)}`, {
        cache: "no-store",
      });
      const body = (await response.json().catch(() => null)) as unknown;
      if (requestProject.current !== projectId) return;
      const result = response.ok ? asNotePage(body) : null;
      if (!result) {
        // The loaded page stays on screen; loading more failed honestly.
        setLoadMoreFailed(true);
        return;
      }
      // Keyset order: the next page comes strictly after what is loaded.
      setLoad({ kind: "ready", notes: [...load.notes, ...result.notes], nextCursor: result.nextCursor });
    } catch {
      if (requestProject.current !== projectId) return;
      setLoadMoreFailed(true);
    } finally {
      if (requestProject.current === projectId) setLoadingMore(false);
    }
  }, [load, projectId]);

  const create = useCallback(async () => {
    if (load.kind === "loading" || load.kind === "failed") return;
    setAdded(false);
    setComposerFailure(null);
    let noteIn: { body: string };
    try {
      noteIn = validateNoteBody(draft);
    } catch (error) {
      setComposerFailure({ kind: "invalid-body", detail: (error as Error).message });
      return;
    }
    setCreating(true);
    try {
      const response = await fetch(`/api/projects/${projectId}/notes`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(noteIn),
      });
      const body = (await response.json().catch(() => null)) as unknown;
      if (requestProject.current !== projectId) return;
      if (!response.ok) {
        const code = (body as { code?: string } | null)?.code;
        setComposerFailure({ kind: "api", status: response.status, code });
        return;
      }
      const created = asNote(body);
      if (!created) {
        setComposerFailure({ kind: "api" });
        return;
      }
      // A created note is the newest record; appending keeps server order.
      setLoad((current) =>
        current.kind === "ready"
          ? { kind: "ready", notes: [...current.notes, created], nextCursor: current.nextCursor }
          : { kind: "ready", notes: [created], nextCursor: null },
      );
      setDraft("");
      setAdded(true);
    } catch {
      if (requestProject.current !== projectId) return;
      setComposerFailure({ kind: "api" });
    } finally {
      if (requestProject.current === projectId) setCreating(false);
    }
  }, [draft, load.kind, projectId]);

  return (
    <div className="notes" aria-live="polite">
      {load.kind === "loading" ? <StateMessage kind="loading" /> : null}

      {load.kind === "failed" ? (
        <NotesFailure status={load.status} code={load.code} onRetry={() => void refresh()} />
      ) : null}

      {load.kind === "empty" ? (
        <StateMessage
          empty={{ title: NOTES_COPY.emptyTitle, body: NOTES_COPY.emptyBody }}
        />
      ) : null}

      {load.kind === "ready" ? <NotesList notes={load.notes} nextCursor={load.nextCursor} /> : null}

      {load.kind === "ready" && load.nextCursor !== null ? (
        <div className="notes__more">
          <button type="button" className="state__retry" onClick={() => void loadMore()} disabled={loadingMore}>
            {loadingMore ? "Loading…" : "Load more notes"}
          </button>
          {loadMoreFailed ? <p className="notes__notice" role="status">Could not load more notes. The loaded notes are still here.</p> : null}
        </div>
      ) : null}

      {load.kind === "ready" || load.kind === "empty" ? (
        <Composer
          draft={draft}
          onDraftChange={setDraft}
          onSubmit={() => void create()}
          creating={creating}
          failure={composerFailure}
          added={added}
          archived={composerFailure?.kind === "api" && isArchived(composerFailure)}
        />
      ) : null}
    </div>
  );
}

/** Narrow the relay body to the contract's NotePage without trusting it. */
function asNotePage(body: unknown): { notes: Note[]; nextCursor: string | null } | null {
  if (typeof body !== "object" || body === null) return null;
  const items = (body as { items?: unknown }).items;
  const nextCursor = (body as { next_cursor?: unknown }).next_cursor;
  if (!Array.isArray(items) || (nextCursor !== null && typeof nextCursor !== "string")) return null;
  const notes: Note[] = [];
  for (const item of items) {
    const note = asNote(item);
    if (!note) return null;
    notes.push(note);
  }
  return { notes, nextCursor };
}

/** Narrow one record to the contract's Note; a malformed record refuses the whole page. */
function asNote(item: unknown): Note | null {
  if (typeof item !== "object" || item === null) return null;
  const record = item as Record<string, unknown>;
  if (typeof record.id !== "string") return null;
  if (typeof record.project_id !== "string") return null;
  if (typeof record.body !== "string") return null;
  if (typeof record.created_at !== "string") return null;
  return { id: record.id, project_id: record.project_id, body: record.body, created_at: record.created_at };
}

function isArchived(failure: { status?: number; code?: string }): boolean {
  return failure.code === "project_archived" || failure.status === 409;
}

function NotesFailure({ status, code, onRetry }: { status?: number; code?: string; onRetry: () => void }) {
  // The #315 classifier owns the status → kind mapping; the copy is fixed
  // and free of internals.
  const { kind } = classifyFailure({ status, code: code === "api_not_configured" ? undefined : code });
  return (
    <StateMessage kind={kind}>
      <button type="button" className="state__retry" onClick={onRetry}>
        Check again
      </button>
    </StateMessage>
  );
}

function NotesList({ notes, nextCursor }: { notes: Note[]; nextCursor: string | null }) {
  const rows = noteListRows({ items: notes, next_cursor: nextCursor });
  return (
    <ul className="notes__list" aria-label={NOTES_COPY.listCaption}>
      {notes.map((note, index) => {
        const row = rows[index];
        return (
          <li key={note.id} className="notes__item">
            <p className="notes__body">{row.body}</p>
            <p className="notes__time">{row.createdAt ?? "Not returned"}</p>
          </li>
        );
      })}
    </ul>
  );
}

function Composer({
  draft,
  onDraftChange,
  onSubmit,
  creating,
  failure,
  added,
  archived,
}: {
  draft: string;
  onDraftChange: (value: string) => void;
  onSubmit: () => void;
  creating: boolean;
  failure: ComposerFailure | null;
  added: boolean;
  archived: boolean;
}) {
  const counter = `${draft.trim().length}/${NOTE_BODY_MAX_LENGTH}`;
  const overLimit = draft.trim().length > NOTE_BODY_MAX_LENGTH;
  return (
    <form
      className="notes__composer"
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
    >
      <label className="notes__label" htmlFor="note-body">
        {NOTES_COPY.composerLabel}
      </label>
      <textarea
        id="note-body"
        className="notes__textarea"
        value={draft}
        onChange={(event) => onDraftChange(event.target.value)}
        rows={3}
        maxLength={NOTE_BODY_MAX_LENGTH}
        aria-describedby="note-body-hint"
      />
      <p className="notes__hint" id="note-body-hint">
        {NOTES_COPY.composerHint} {counter}
      </p>

      {failure?.kind === "invalid-body" ? (
        <p className="notes__warning" role="alert">
          {NOTES_COPY.composerFailed} {failure.detail}
        </p>
      ) : null}

      {failure?.kind === "api" && archived ? (
        <p className="notes__warning" role="alert">
          {NOTES_COPY.composerFailed} This project is archived and read-only; notes cannot be added.
        </p>
      ) : null}

      {failure?.kind === "api" && !archived ? (
        <p className="notes__warning" role="alert">
          {NOTES_COPY.composerFailed} {composerApiCopy(failure)}
        </p>
      ) : null}

      {added && !failure ? (
        <p className="notes__notice" role="status">
          {NOTES_COPY.addedNotice}
        </p>
      ) : null}

      <button type="submit" className="state__retry" disabled={creating || overLimit}>
        {creating ? "Adding…" : NOTES_COPY.composerAction}
      </button>
    </form>
  );
}

/** Fixed, classifier-backed copy for a failed create — no internals. */
function composerApiCopy(failure: { status?: number; code?: string }): string {
  const { kind } = classifyFailure({
    status: failure.status,
    code: failure.code === "api_not_configured" ? undefined : failure.code,
  });
  if (kind === "unauthorized") return "Your session has expired. Sign in again to add notes.";
  if (kind === "forbidden") return "Your role on this project does not allow adding notes.";
  if (kind === "network") return "The request did not go through. Check your connection and try again.";
  if (kind === "not-ready") return "The API is not ready yet. Wait a moment and try again.";
  return "Try again; if it keeps failing, come back later.";
}
