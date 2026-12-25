// Security-state copy and guards for the shared security components
// (issue #313). Pure logic and fixed strings only: the .tsx components are
// thin renderers of this module, and the unit tests pin every status variant
// here so a component cannot drift from the behaviour rules.
//
// Behaviour rules encoded here (issue #313):
// 1. "Untrusted" is not a malware verdict — it means not vetted yet.
// 2. "Signature present" is not "signature verified"; the verified view
//    exists only with a named verifier.
// 3. AI-generated text is advisory and never evidence.
// 4. A researcher review state renders only when persisted data backs it
//    (reviewer and time); anything less renders nothing.
// 5. Authorization copy never asserts whether an inaccessible resource exists.

export type SignatureState = "unsigned" | "present" | "verified";

export type SignatureStatusInput =
  | { state: "unsigned" }
  | { state: "present" }
  /** Only a caller that actually verified against a trusted key may pass this. */
  | { state: "verified"; verifiedBy: string };

export const SIGNATURE_COPY: Record<SignatureState, { label: string; detail: string }> = {
  unsigned: {
    label: "Unsigned",
    detail: "No signature accompanies this record.",
  },
  present: {
    label: "Signature present",
    detail: "A signature accompanies the record. Presence is not verification.",
  },
  verified: {
    label: "Signature verified",
    detail: "The signature was checked against a trusted public key.",
  },
};

/**
 * Resolve the visible copy for a signature status. The verified variant
 * exists only when the caller names who verified it — the type system and
 * this guard both refuse to render verification without backing.
 */
export function signatureView(input: SignatureStatusInput): { label: string; detail: string; verifier?: string } {
  const copy = SIGNATURE_COPY[input.state];
  if (input.state === "verified") {
    const verifier = input.verifiedBy.trim();
    if (!verifier) {
      // Fail closed: a "verified" claim without a verifier renders as merely
      // present, never as verified.
      return SIGNATURE_COPY.present;
    }
    return { ...copy, verifier };
  }
  return copy;
}

export const UNTRUSTED_COPY = {
  label: "Untrusted content",
  detail:
    "This content has not been reviewed or vetted by anyone. Untrusted says nothing about what the content is — it only means no one has trusted it yet.",
};

export const AI_LABEL_COPY = {
  label: "AI-generated",
  detail: "Advisory only. AI output is never evidence and never proves a finding.",
};

export const REDACTION_COPY = {
  label: "Redacted",
  detail: "Parts of this content are withheld on purpose.",
};

export const AUTHORIZATION_COPY = {
  label: "Not allowed",
  // One canonical sentence for every authorization outcome: it neither
  // confirms nor denies that the resource exists.
  detail: "You do not have access to this resource with your current account. Check with the project owner.",
};

/** A persisted review state: exactly what the API persisted, nothing more. */
export type ReviewStateInput =
  | { status: "unreviewed" }
  | { status: "reviewed" | "changes-requested" | "approved"; reviewer: string; reviewedAt: string };

export const REVIEW_COPY: Record<Exclude<ReviewStateInput, { status: "unreviewed" }>["status"], string> = {
  reviewed: "Reviewed",
  "changes-requested": "Changes requested",
  approved: "Approved",
};

/**
 * The review state to render, or null when nothing may be claimed: an
 * unreviewed record and any state missing its reviewer or time render
 * nothing at all (issue #313 rule 4).
 */
export function reviewView(
  state: ReviewStateInput,
): { label: string; detail: string } | null {
  if (state.status === "unreviewed") return null;
  const reviewer = state.reviewer.trim();
  const when = new Date(state.reviewedAt);
  if (!reviewer || Number.isNaN(when.getTime())) return null;
  return {
    label: REVIEW_COPY[state.status],
    detail: `By ${reviewer} on ${when.toLocaleString()}`,
  };
}
