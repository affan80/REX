// The projects directory (issue #419): the authoritative entry point to the
// per-project screens. The listing is the API's caller-scoped directory
// (`GET /v1/projects` via the same-origin relay) — the view renders exactly
// what the caller's identity can access, oldest first, with no client-side
// authorization decision; 401/403 render as first-class states. Project
// create/edit/archive and membership management are out of scope here.

import { ProjectsDirectory } from "@/components/projects/projects-directory";

export default function ProjectsPage() {
  return (
    <section className="page">
      <h1 className="page__title">Projects</h1>
      <p className="page__introduction">
        The projects this identity can access, exactly as the API returned them — oldest first, no client-side
        filtering. Each project links to its existing screens; archived projects are read-only.
      </p>
      <ProjectsDirectory />
    </section>
  );
}
