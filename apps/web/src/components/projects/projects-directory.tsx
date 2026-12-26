"use client";

// ProjectsDirectory (issue #419): the caller-scoped projects directory. The
// only network call is the same-origin GET relay — the one operation the
// verified contract offers this screen (the caller-scoped, keyset-paginated
// list). The server's ordering is preserved exactly (oldest first, keyset
// pages appended in order). Every state the API can produce renders through
// the shared #315 primitives: loading, empty, 401, 403 (a first-class state,
// never decided client-side), network/server, invalid, and the dev-wildcard
// `wildcard_not_enumerable` refusal as its own classified state. Archived
// projects render read-only; every listed project links to its existing
// per-project screens. Project names/descriptions render as text — React
// text nodes, no HTML surface anywhere.

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { StateMessage } from "@/components/states/state-message";
import { classifyFailure } from "@/lib/failures";
import {
  PROJECTS_COPY,
  type Project,
  type ProjectPage,
  type ProjectRow,
  nextPageQuery,
  projectRows,
} from "@/lib/projects";

type Load =
  | { kind: "loading" }
  | { kind: "ready"; rows: ProjectRow[]; nextCursor: string | null }
  | { kind: "empty" }
  | { kind: "failed"; status?: number; code?: string };

export function ProjectsDirectory() {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadMoreFailed, setLoadMoreFailed] = useState(false);
  // Guards against a stale response overwriting a newer one (e.g. a retry
  // racing the first load): each fetch tags the response generation it may
  // update.
  const requestGeneration = useRef(0);

  const refresh = useCallback(async () => {
    requestGeneration.current += 1;
    const generation = requestGeneration.current;
    setLoad({ kind: "loading" });
    setLoadMoreFailed(false);
    try {
      const response = await fetch("/api/projects", { cache: "no-store" });
      const body = (await response.json().catch(() => null)) as unknown;
      if (requestGeneration.current !== generation) return;
      if (!response.ok) {
        const code = (body as { code?: string } | null)?.code;
        setLoad({ kind: "failed", status: response.status, code });
        return;
      }
      const result = asProjectPage(body);
      if (!result) {
        setLoad({ kind: "failed" });
        return;
      }
      setLoad(
        result.items.length === 0
          ? { kind: "empty" }
          : { kind: "ready", rows: projectRows(result), nextCursor: result.next_cursor },
      );
    } catch {
      if (requestGeneration.current !== generation) return;
      setLoad({ kind: "failed" });
    }
  }, []);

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
      const response = await fetch(`/api/projects?${new URLSearchParams(query)}`, {
        cache: "no-store",
      });
      const body = (await response.json().catch(() => null)) as unknown;
      const result = response.ok ? asProjectPage(body) : null;
      if (!result) {
        // The loaded page stays on screen; loading more failed honestly.
        setLoadMoreFailed(true);
        return;
      }
      // Keyset order: the next page comes strictly after what is loaded.
      setLoad({ kind: "ready", rows: [...load.rows, ...projectRows(result)], nextCursor: result.next_cursor });
    } catch {
      setLoadMoreFailed(true);
    } finally {
      setLoadingMore(false);
    }
  }, [load]);

  return (
    <div className="projects" aria-live="polite">
      {load.kind === "loading" ? <StateMessage kind="loading" /> : null}

      {load.kind === "failed" ? (
        <ProjectsFailure status={load.status} code={load.code} onRetry={() => void refresh()} />
      ) : null}

      {load.kind === "empty" ? (
        <StateMessage empty={{ title: PROJECTS_COPY.emptyTitle, body: PROJECTS_COPY.emptyBody }} />
      ) : null}

      {load.kind === "ready" ? <ProjectsList rows={load.rows} /> : null}

      {load.kind === "ready" && load.nextCursor !== null ? (
        <div className="projects__more">
          <button type="button" className="state__retry" onClick={() => void loadMore()} disabled={loadingMore}>
            {loadingMore ? "Loading…" : PROJECTS_COPY.loadMore}
          </button>
          {loadMoreFailed ? (
            <p className="projects__notice" role="status">
              {PROJECTS_COPY.loadMoreFailed}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/** Narrow the relay body to the contract's ProjectPage without trusting it. */
function asProjectPage(body: unknown): ProjectPage | null {
  if (typeof body !== "object" || body === null) return null;
  const items = (body as { items?: unknown }).items;
  const nextCursor = (body as { next_cursor?: unknown }).next_cursor;
  if (!Array.isArray(items) || (nextCursor !== null && typeof nextCursor !== "string")) return null;
  const projects: Project[] = [];
  for (const item of items) {
    const project = asProject(item);
    if (!project) return null;
    projects.push(project);
  }
  return { items: projects, next_cursor: nextCursor };
}

/** Narrow one record to the contract's Project; a malformed record refuses the whole page. */
function asProject(item: unknown): Project | null {
  if (typeof item !== "object" || item === null) return null;
  const record = item as Record<string, unknown>;
  if (typeof record.id !== "string") return null;
  if (typeof record.name !== "string") return null;
  if (typeof record.description !== "string") return null;
  if (typeof record.state !== "string") return null;
  if (typeof record.owner_subject !== "string") return null;
  if (typeof record.created_at !== "string") return null;
  if (typeof record.updated_at !== "string") return null;
  return {
    id: record.id,
    name: record.name,
    description: record.description,
    state: record.state,
    owner_subject: record.owner_subject,
    created_at: record.created_at,
    updated_at: record.updated_at,
  };
}

function ProjectsFailure({ status, code, onRetry }: { status?: number; code?: string; onRetry: () => void }) {
  // The #315 classifier owns the status → kind mapping, including the
  // dev-wildcard refusal's own state; the copy is fixed and free of internals.
  const { kind } = classifyFailure({ status, code });
  return (
    <StateMessage kind={kind}>
      <button type="button" className="state__retry" onClick={onRetry}>
        Check again
      </button>
    </StateMessage>
  );
}

function ProjectsList({ rows }: { rows: ProjectRow[] }) {
  return (
    <ul className="projects__list" aria-label={PROJECTS_COPY.listCaption}>
      {rows.map((row) => (
        <li key={row.id} className="projects__item">
          <div className="projects__heading">
            <h3 className="projects__name">{row.name}</h3>
            <span className="projects__state">{row.state}</span>
            {row.archived ? <span className="projects__badge">{PROJECTS_COPY.archivedBadge}</span> : null}
          </div>
          {row.description ? <p className="projects__description">{row.description}</p> : null}
          <p className="projects__meta">
            Created {row.createdAt ?? PROJECTS_COPY.notReturned} · Updated {row.updatedAt ?? PROJECTS_COPY.notReturned} ·
            Owner {row.owner}
          </p>
          <ul className="projects__links" aria-label={`Screens for ${row.name}`}>
            {PROJECTS_COPY.projectLinks.map((link) => (
              <li key={link.segment}>
                <Link className="projects__link" href={`/projects/${row.id}/${link.segment}`}>
                  {link.label}
                </Link>
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ul>
  );
}
