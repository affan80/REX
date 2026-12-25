// EvidenceIntegrityMetadata (issue #313): renders the integrity fields of one
// signed evidence record as the API returns them. The prop shape mirrors the
// contract's evidence record (OpenAPI: evidence_id, permit_jti,
// artifact_sha256, result_hash, tool_name, signed_at, signer_kid; matrix §3);
// issues #311/#312 will pass SDK objects straight in — the fields below are
// the same contract fields, not a second source of truth.

import { ProvenancePanel, type ProvenanceEntry } from "@/components/security/provenance-panel";

export type EvidenceIntegrityFields = {
  evidenceId: string;
  permitJti: string;
  artifactSha256: string;
  resultHash: string;
  toolName: string;
  signerKid: string;
  /** Epoch seconds, exactly as the API returns; 0 or missing renders nothing. */
  signedAt?: number;
};

function signedAtView(signedAt: number | undefined): string | null {
  // Display a timestamp only when the record actually carries one.
  if (typeof signedAt !== "number" || !Number.isFinite(signedAt) || signedAt <= 0) return null;
  const date = new Date(signedAt * 1_000);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export function EvidenceIntegrityMetadata({ evidence }: { evidence: EvidenceIntegrityFields }) {
  const when = signedAtView(evidence.signedAt);
  const entries: ProvenanceEntry[] = [
    { label: "Evidence ID", value: evidence.evidenceId, mono: true, copyable: true },
    { label: "Permit JTI", value: evidence.permitJti, mono: true, copyable: true },
    { label: "Artifact SHA-256", value: evidence.artifactSha256, mono: true, copyable: true },
    { label: "Result hash", value: evidence.resultHash, mono: true, copyable: true },
    { label: "Tool", value: evidence.toolName },
    { label: "Signer key ID", value: evidence.signerKid, mono: true, copyable: true },
    ...(when ? [{ label: "Signed at", value: when, mono: true, copyable: true }] : []),
  ];
  return (
    <ProvenancePanel
      title="Evidence integrity"
      entries={entries}
    />
  );
}
