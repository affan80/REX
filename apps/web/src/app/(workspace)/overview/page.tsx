// Overview placeholder (issue #306 hands the screen to #308).
// AVAILABILITY RULE: this page must not fabricate health or readiness data —
// it states exactly what exists today and what #308 will add.

export default function OverviewPage() {
  return (
    <section className="page">
      <h1 className="page__title">Overview</h1>
      <div className="page__card page__card--planned">
        <h2 className="page__card-title">Planned — live health and readiness</h2>
        <p>
          This screen will show the real API health and readiness states. It is not built yet:
          the workspace has no authenticated API session, so nothing here claims to be live and
          no sample data is shown.
        </p>
        <p className="page__card-note">
          Status strip and sidebar items marked “Planned” follow the same rule: unavailable
          features are never represented as working.
        </p>
      </div>
    </section>
  );
}
