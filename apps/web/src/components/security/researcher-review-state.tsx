// ResearcherReviewState (issue #313): presentation of a persisted review
// state. The component renders ONLY what the API persisted — an unreviewed
// record, or a state missing its reviewer or time, renders nothing (rule 4).
// There is no invented backend state here; the statuses are exactly the ones
// the caller passes from persisted data.

import { type ReviewStateInput, reviewView } from "@/lib/security-states";

export function ResearcherReviewState({ review }: { review: ReviewStateInput }) {
  const view = reviewView(review);
  if (!view) return null;
  return (
    <div className={`sec sec--review sec--review-${review.status}`}>
      <span className="sec-badge sec-badge--review">{view.label}</span>
      <p className="sec__detail">{view.detail}</p>
    </div>
  );
}
