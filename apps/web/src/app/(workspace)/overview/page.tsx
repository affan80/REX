// Overview placeholder (issue #306 hands the screen to #308), rendered with
// the shared state primitive from #315 so planned states look the same
// everywhere. AVAILABILITY RULE: no fabricated health or readiness data.

import { StateMessage } from "@/components/states/state-message";

export default function OverviewPage() {
  return (
    <section className="page">
      <h1 className="page__title">Overview</h1>
      <StateMessage kind="not-implemented">
        <p className="state__meta">
          This screen will show real API health and readiness once the authenticated workspace can
          call the API. Nothing here claims to be live.
        </p>
      </StateMessage>
    </section>
  );
}
