// Evidence explorer tests (issue #312): order preservation, field mapping,
// timestamp handling, and the signature-semantics rules (presence is not
// verification; no fabricated verifier).
import { describe, it } from "node:test";
import { deepEqual, match, strictEqual } from "node:assert";

import {
  EVIDENCE_COPY,
  type EvidenceRecord,
  evidenceListRows,
  evidenceSignatureView,
  formatSignedAt,
} from "../src/lib/evidence.ts";

function record(overrides: Partial<EvidenceRecord> = {}): EvidenceRecord {
  return {
    evidence_id: "aaaaaaaa-0000-4000-8000-000000000001",
    project_id: "7e57d004-2b97-0e25-a59e-00ddb1234567",
    permit_jti: "bbbbbbbb-0000-4000-8000-000000000002",
    artifact_sha256: "11".repeat(32),
    tool_name: "benign-analyser",
    result_hash: "22".repeat(32),
    signed_at: 1766636400,
    signature: "ab".repeat(64),
    signer_kid: "evidence-key-1",
    ...overrides,
  };
}

describe("evidence list rows (issue #312)", () => {
  it("preserves the server's ordering exactly (no client-side sort)", () => {
    // Deliberately unsorted input: the rows must come back in the same order.
    const later = record({ evidence_id: "a-2", signed_at: 2000000000 });
    const earlier = record({ evidence_id: "a-1", signed_at: 1000000000 });
    const rows = evidenceListRows([later, earlier]);
    deepEqual(rows.map((row) => row.evidenceId), ["a-2", "a-1"]);
  });

  it("maps the documented fields to the list view", () => {
    const [row] = evidenceListRows([record()]);
    strictEqual(row.tool, "benign-analyser");
    strictEqual(row.artifactSha256, "11".repeat(32));
    strictEqual(row.resultHash, "22".repeat(32));
    match(row.signedAt ?? "", /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
  });

  it("renders an empty array as an empty list, not an error", () => {
    deepEqual(evidenceListRows([]), []);
  });
});

describe("signed_at rendering (issue #312)", () => {
  it("formats valid epochs and refuses junk", () => {
    strictEqual(formatSignedAt(1766636400), new Date(1766636400 * 1000).toISOString());
    strictEqual(formatSignedAt(0), null);
    strictEqual(formatSignedAt(-5), null);
    strictEqual(formatSignedAt(Number.NaN), null);
    strictEqual(formatSignedAt(undefined), null);
  });
});

describe("signature semantics (issue #312 rules 8-9)", () => {
  it("always renders presence, never verification", () => {
    deepEqual(evidenceSignatureView(), { state: "present" });
  });

  it("states verification is unavailable without implying a verdict", () => {
    match(EVIDENCE_COPY.verificationUnavailable, /Verification unavailable/);
    match(EVIDENCE_COPY.verificationUnavailable, /not proof/);
    strictEqual(/verified|verified badge/i.test(EVIDENCE_COPY.verificationUnavailable.replace("not proof that it was checked", "")), false);
  });

  it("describes the empty state without implying failure", () => {
    match(EVIDENCE_COPY.emptyTitle, /No evidence yet/);
    match(EVIDENCE_COPY.emptyBody, /when analysis jobs produce signed results/);
    strictEqual(/error|failed/i.test(EVIDENCE_COPY.emptyBody), false);
  });

  it("keeps the server ordering statement in the caption", () => {
    match(EVIDENCE_COPY.listCaption, /oldest last/);
    match(EVIDENCE_COPY.listCaption, /as the API ordered/);
  });
});
