// Evidence explorer logic (issue #312).
//
// The evidence list API (verified in services/api/src/rex_api/artifacts.py
// and OpenAPI v1.2.0) returns a plain array — no pagination — ordered by the
// server as `ORDER BY signed_at, evidence_id` (oldest last). Every field is
// required in the contract, but the view still treats absent values as "not
// returned" rather than fabricating them, and the server's ordering is
// preserved exactly: no client-side sorting, no filtering that would imply
// completeness the API does not promise.

export type EvidenceRecord = {
  evidence_id: string;
  project_id: string;
  permit_jti: string;
  artifact_sha256: string;
  tool_name: string;
  result_hash: string;
  signed_at: number;
  signature: string;
  signer_kid: string;
};

export type EvidenceListRow = {
  evidenceId: string;
  tool: string;
  artifactSha256: string;
  resultHash: string;
  /** ISO timestamp when the record carries a valid epoch; null otherwise. */
  signedAt: string | null;
};

/**
 * Map records to list rows in the exact order the server returned. The UI
 * never re-sorts: the server's ordering is the documented behaviour.
 */
export function evidenceListRows(records: EvidenceRecord[]): EvidenceListRow[] {
  return records.map((record) => ({
    evidenceId: record.evidence_id,
    tool: record.tool_name,
    artifactSha256: record.artifact_sha256,
    resultHash: record.result_hash,
    signedAt: formatSignedAt(record.signed_at),
  }));
}

/** Epoch seconds (the contract's `signed_at`) to ISO 8601; invalid means null. */
export function formatSignedAt(signedAt: number | undefined): string | null {
  if (typeof signedAt !== "number" || !Number.isFinite(signedAt) || signedAt <= 0) return null;
  const date = new Date(signedAt * 1_000);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export const EVIDENCE_COPY = {
  emptyTitle: "No evidence yet",
  emptyBody: "This project has no signed evidence records. Evidence appears here when analysis jobs produce signed results.",
  listCaption: "Signed evidence records, oldest last, exactly as the API ordered them.",
  verificationUnavailable:
    "Verification unavailable: no signature verifier is configured in this deployment. A signature being present is not proof that it was checked.",
};

/**
 * The signature view the explorer may render. The list API only proves
 * presence; no verification endpoint exists (matrix §4), so this is always
 * "present" plus the unavailable note — never a verified badge.
 */
export function evidenceSignatureView(): { state: "present" } {
  return { state: "present" };
}
