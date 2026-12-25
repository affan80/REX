// Security-state copy and guard tests (issue #313). Every behaviour rule the
// issue states is pinned here so the components cannot drift: untrusted is
// not a verdict, presence is not verification, AI text is advisory, review
// states render only with persisted backing, and authorization copy never
// leaks whether a resource exists.
import { describe, it } from "node:test";
import { deepEqual, match, strictEqual } from "node:assert";

import {
  AI_LABEL_COPY,
  AUTHORIZATION_COPY,
  REDACTION_COPY,
  REVIEW_COPY,
  UNTRUSTED_COPY,
  reviewView,
  signatureView,
} from "../src/lib/security-states.ts";

describe("signature status (issue #313 rule 2)", () => {
  it("renders every status variant with its fixed copy", () => {
    deepEqual(signatureView({ state: "unsigned" }), {
      label: "Unsigned",
      detail: "No signature accompanies this record.",
    });
    deepEqual(signatureView({ state: "present" }), {
      label: "Signature present",
      detail: "A signature accompanies the record. Presence is not verification.",
    });
    const verified = signatureView({ state: "verified", verifiedBy: "evidence verifier #312" });
    strictEqual(verified.label, "Signature verified");
    match(verified.verifier ?? "", /evidence verifier/);
  });

  it("never renders verification without a named verifier", () => {
    // A caller bug cannot fabricate a verified state: without the verifier it
    // downgrades to "present".
    const degraded = signatureView({ state: "verified", verifiedBy: "   " });
    strictEqual(degraded.label, "Signature present");
    strictEqual(degraded.verifier, undefined);
  });

  it("keeps 'present' and 'verified' visibly distinct", () => {
    const present = signatureView({ state: "present" });
    const verified = signatureView({ state: "verified", verifiedBy: "k01" });
    match(present.detail, /not verification/);
    strictEqual(present.label !== verified.label, true);
  });
});

describe("untrusted content (issue #313 rule 1)", () => {
  it("describes untrusted as unvetted, never as a verdict", () => {
    match(UNTRUSTED_COPY.detail, /not been reviewed or vetted/);
    // The copy must not call the content malicious, dangerous or infected.
    strictEqual(/malware|malicious|dangerous|infected/i.test(UNTRUSTED_COPY.detail), false);
  });
});

describe("AI-generated label (issue #313 rule 3)", () => {
  it("marks output as advisory and never evidence", () => {
    match(AI_LABEL_COPY.detail, /advisory/i);
    match(AI_LABEL_COPY.detail, /never evidence/i);
  });
});

describe("redaction notice", () => {
  it("withholds on purpose without dramatizing", () => {
    match(REDACTION_COPY.detail, /withheld on purpose/);
  });
});

describe("authorization copy (issue #313 rule 5)", () => {
  it("never asserts whether the resource exists", () => {
    const visible = `${AUTHORIZATION_COPY.label} ${AUTHORIZATION_COPY.detail}`;
    // No existence claim in either direction.
    strictEqual(/exist|exists|doesn'?t exist|not found|no such/i.test(visible), false);
    // It names the reachable action instead.
    match(visible, /project owner/);
  });
});

describe("researcher review state (issue #313 rule 4)", () => {
  it("renders only persisted review states", () => {
    strictEqual(reviewView({ status: "unreviewed" }), null);
    for (const status of ["reviewed", "changes-requested", "approved"] as const) {
      const view = reviewView({ status, reviewer: "dana", reviewedAt: "2026-12-24T10:00:00Z" });
      strictEqual(view?.label, REVIEW_COPY[status]);
      match(view?.detail ?? "", /dana/);
    }
  });

  it("renders nothing when persisted backing is incomplete", () => {
    strictEqual(reviewView({ status: "reviewed", reviewer: "", reviewedAt: "2026-12-24T10:00:00Z" }), null);
    strictEqual(reviewView({ status: "approved", reviewer: "dana", reviewedAt: "not-a-date" }), null);
  });
});
