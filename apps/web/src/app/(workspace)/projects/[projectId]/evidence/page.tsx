// Project-scoped evidence explorer (issue #312): the read-only list of this
// project's signed evidence records. The project ID is an untrusted URL
// locator — every authorization decision stays with the API (403 renders as
// a first-class state). No record is ever modified: the explorer's only
// network call is the same-origin GET relay.

import { EvidenceExplorer } from "@/components/evidence/evidence-explorer";

export default async function EvidencePage({ params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params;
  return (
    <section className="page">
      <h1 className="page__title">Evidence</h1>
      <p className="page__introduction">
        Signed evidence records for this project, exactly as the API returned them — oldest last, no
        client-side filtering. Every record links an analysis result to its artifact and signing
        metadata.
      </p>
      <EvidenceExplorer projectId={projectId} />
    </section>
  );
}
