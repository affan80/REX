// Route-level loading state for the workspace group (issue #315): a quiet
// skeleton announced by a polite live region, no decorative animation.

export default function WorkspaceLoading() {
  return (
    <section className="page" aria-busy="true">
      <div className="state state--loading" role="status" aria-live="polite" aria-atomic="true">
        <h3 className="state__title">Loading</h3>
        <p className="state__body">Fetching the data.</p>
        <div className="state__skeleton" aria-hidden="true">
          <span />
          <span />
          <span />
        </div>
      </div>
    </section>
  );
}
