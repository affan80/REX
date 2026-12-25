// Overview (issue #308): the first useful workspace screen, using only
// observable backend information.
//
// Sections and their honesty rules:
// - Service health/readiness: real observation of /healthz and /readyz via
//   the same-origin /api/health handler (ServiceHealth, below).
// - Capability states: the API (docs/api/openapi.json) exposes four
//   project-scoped sub-resources and nothing else — no project listing, no
//   workers/AI-gateway/metrics/activity endpoints — so every capability row
//   here renders the shared planned state, never fabricated numbers.
// - Recent activity: the layout in issue #308 says to render it only when a
//   real activity API exists; none does, so there is no activity section.

import { ServiceHealth } from "@/components/health/service-health";
import { StateMessage } from "@/components/states/state-message";

const CAPABILITY_STATES: Array<{ title: string; body: string }> = [
  {
    title: "Projects",
    body: "The API has no project listing or identity endpoint yet, so no project can be shown here. Nothing is fabricated.",
  },
  {
    title: "Artifacts",
    body: "Artifact operations exist per project, but no authoritative project identity is obtainable yet, so nothing can be listed.",
  },
  {
    title: "Evidence",
    body: "Evidence operations exist per project, but no authoritative project identity is obtainable yet, so nothing can be listed.",
  },
  {
    title: "Findings",
    body: "The findings lifecycle has no public API yet; once it ships, findings appear here with their evidence links.",
  },
  {
    title: "Workers",
    body: "Worker registration and health are not exposed by the public API, so this service cannot be observed from here.",
  },
  {
    title: "AI gateway",
    body: "The AI gateway has no public interface yet; provider health will be observable once it ships.",
  },
  {
    title: "Project metrics",
    body: "No metrics endpoint is exposed by the API; every count on this screen would be invented, so there are none.",
  },
];

export default function OverviewPage() {
  return (
    <section className="page">
      <h1 className="page__title">Overview</h1>

      <p className="page__introduction">
        This workstation is the control surface of the REX evidence-centric reverse-engineering platform. It
        shows only what the platform actually exposes: statuses below come from real responses, and a
        capability without an API is labelled as such instead of being simulated.
      </p>

      <section className="page__section" aria-labelledby="overview-health">
        <h2 id="overview-health">Service health</h2>
        <ServiceHealth />
      </section>

      <section className="page__section" aria-labelledby="overview-capabilities">
        <h2 id="overview-capabilities">Capabilities</h2>
        <div className="capability-grid">
          {CAPABILITY_STATES.map((capability) => (
            <StateMessage key={capability.title} kind="not-implemented" title={capability.title}>
              <p className="state__meta">{capability.body}</p>
            </StateMessage>
          ))}
        </div>
      </section>
    </section>
  );
}
