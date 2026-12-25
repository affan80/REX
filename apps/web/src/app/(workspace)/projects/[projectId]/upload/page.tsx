// Project-scoped artifact intake (issue #310): the real upload screen.
//
// The project ID comes from the URL, exactly as the API scopes every
// operation. The URL value is an untrusted locator, never an authorization
// decision: the API enforces membership (403) and existence on every call,
// and this screen renders the refusal states as first-class outcomes. There
// is deliberately no project selector or fabricated project record (the
// project-identity contract is tracked in issue #309).

import { UploadPanel } from "@/components/artifacts/upload-panel";
import { UntrustedArtifactNotice } from "@/components/security";

export default async function ArtifactUploadPage({ params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params;
  return (
    <section className="page">
      <h1 className="page__title">Artifact upload</h1>
      <p className="page__introduction">
        Stream a file into this project&apos;s artifact store. The bytes are hashed and stored exactly as
        received; nothing is parsed, previewed or executed, and nothing is analysed yet.
      </p>
      <UntrustedArtifactNotice subject={projectId} />
      <div className="page__section">
        <UploadPanel projectId={projectId} />
      </div>
    </section>
  );
}
