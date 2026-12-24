"use client";

// Route-segment error boundary for the workspace group (issue #315). The
// copy comes from the shared failure table (fixed, no internals); "Try
// again" only re-renders the segment — it never repeats a mutation.

import { StateMessage } from "@/components/states/state-message";
import { classifyFailure } from "@/lib/failures";

export default function WorkspaceError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  // Client-side render failures have no HTTP status: classify them without
  // leaking the error object's internals into the UI.
  const { kind } = classifyFailure({ message: error });
  return (
    <section className="page">
      <StateMessage kind={kind}>
        <button type="button" className="state__retry" onClick={() => reset()}>
          Try again
        </button>
      </StateMessage>
    </section>
  );
}
