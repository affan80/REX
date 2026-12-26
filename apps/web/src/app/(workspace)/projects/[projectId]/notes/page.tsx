// Project-scoped research notes (issue #309): the working record for this
// project. The project ID is an untrusted URL locator — every authorization
// decision stays with the API (401/403 render as first-class states). The
// view's only network calls are the same-origin list/create relays; note
// text renders as text, never as HTML.

import { NotesPanel } from "@/components/notes/notes-panel";

export default async function NotesPage({ params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params;
  return (
    <section className="page">
      <h1 className="page__title">Notes</h1>
      <p className="page__introduction">
        Research notes for this project, exactly as the API returned them — oldest first, no client-side
        filtering. Notes are the analyst's working record; they are plain text and are never treated as
        markup.
      </p>
      <NotesPanel projectId={projectId} />
    </section>
  );
}
