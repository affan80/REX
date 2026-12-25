// StateMessage: the shared state primitive (issue #315). Every data screen
// renders loading, empty, failure and not-implemented states through this
// component so the copy, the accessible live region and the visual language
// stay consistent. Failures pass through classifyFailure(); their copy is
// fixed in src/lib/failures.ts and never carries internals.

import Link from "next/link";

import { FAILURE_COPY, classifyFailure, type FailureInput, type FailureKind } from "@/lib/failures";

/** A state is either loading or one of the classified failure kinds. */
type StateKind = FailureKind | "loading";

type StateMessageProps = {
  /** The state to render; failures are classified from `failure` when omitted. */
  kind?: StateKind;
  /** Failure details (status/code/error) classified into a failure kind. */
  failure?: FailureInput;
  /** Empty-state wording for data screens: present but no rows, or absent capability. */
  empty?: { title: string; body: string };
  /**
   * Optional title override for the planned state: a card names the
   * capability it describes (issue #308) instead of repeating "Not
   * available yet". The body stays the fixed planned copy.
   */
  title?: string;
  /** Retry affordance (client components pass a callback; server pages omit it). */
  children?: React.ReactNode;
};

export function StateMessage({ kind, failure, empty, title, children }: StateMessageProps) {
  let heading: string;
  let body: string;
  let variant: "loading" | "empty" | "planned" | "failure";

  if (empty) {
    heading = empty.title;
    body = empty.body;
    variant = "empty";
  } else if (kind === "not-implemented") {
    heading = title ?? FAILURE_COPY["not-implemented"].title;
    body = FAILURE_COPY["not-implemented"].body;
    variant = "planned";
  } else if (kind === "loading") {
    heading = "Loading";
    body = "Fetching the data.";
    variant = "loading";
  } else {
    const failureKind = kind ?? classifyFailure(failure ?? {}).kind;
    const copy = FAILURE_COPY[failureKind];
    heading = copy.title;
    body = copy.body;
    variant = "failure";
  }

  return (
    <div
      className={["state", `state--${variant}`].join(" ")}
      role={variant === "loading" ? "status" : variant === "failure" ? "alert" : undefined}
      aria-live={variant === "loading" ? "polite" : undefined}
      aria-atomic={variant === "loading" ? "true" : undefined}
    >
      <h3 className="state__title">{heading}</h3>
      <p className="state__body">{body}</p>
      {children}
    </div>
  );
}

/** The landing page after a failed workspace render: retry via a full reload. */
export function StateRetryLink({ href = "/overview", label = "Try again" }: { href?: string; label?: string }) {
  return (
    <p className="state__actions">
      <Link href={href}>{label}</Link>
    </p>
  );
}
