// Public surface of the shared security components (issue #313).
// Documentation with correct usage examples: docs/ui/security-components.md.

export { AiGeneratedLabel, RedactionNotice, UntrustedArtifactNotice } from "@/components/security/notices";
export { SignatureStatus } from "@/components/security/signature-status";
export { ProvenancePanel, type ProvenanceEntry } from "@/components/security/provenance-panel";
export { CopyIdentifier } from "@/components/security/copy-identifier";
export { EvidenceIntegrityMetadata, type EvidenceIntegrityFields } from "@/components/security/evidence-integrity-metadata";
export { AuthorizationError, PermissionDeniedState } from "@/components/security/authorization";
export { ResearcherReviewState } from "@/components/security/researcher-review-state";
export { type ReviewStateInput, type SignatureStatusInput } from "@/lib/security-states";
