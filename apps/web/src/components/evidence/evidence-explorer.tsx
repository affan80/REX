"use client";

// EvidenceExplorer (issue #312): the project-scoped evidence list plus a
// selected-record inspector. Read-only by construction — the only network
// call is the same-origin GET relay. The server's ordering is preserved
// (oldest last, no client-side sorting); empty, failure and permission
// states render through the shared #315 primitives; the inspector separates
// "signature present" from verification, which is unavailable in this
// deployment (no verifier exists — rule 9).

import { useCallback, useEffect, useState } from "react";

import { CopyIdentifier } from "@/components/security/copy-identifier";
import { EvidenceIntegrityMetadata } from "@/components/security/evidence-integrity-metadata";
import { SignatureStatus } from "@/components/security/signature-status";
import { StateMessage } from "@/components/states/state-message";
import { classifyFailure } from "@/lib/failures";
import {
  EVIDENCE_COPY,
  type EvidenceListRow,
  type EvidenceRecord,
  evidenceListRows,
  evidenceSignatureView,
} from "@/lib/evidence";

type Load =
  | { kind: "loading" }
  | { kind: "ready"; records: EvidenceRecord[] }
  | { kind: "empty" }
  | { kind: "failed"; status?: number; code?: string };

export function EvidenceExplorer({ projectId }: { projectId: string }) {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [selected, setSelected] = useState<EvidenceRecord | null>(null);

  const refresh = useCallback(async () => {
    setLoad({ kind: "loading" });
    setSelected(null);
    try {
      const response = await fetch(`/api/projects/${projectId}/evidence`, { cache: "no-store" });
      const body = (await response.json().catch(() => null)) as unknown;
      if (!response.ok) {
        const code = (body as { code?: string } | null)?.code;
        setLoad({ kind: "failed", status: response.status, code });
        return;
      }
      const records = Array.isArray(body) ? (body as EvidenceRecord[]) : null;
      if (!records) {
        setLoad({ kind: "failed" });
        return;
      }
      setLoad(records.length === 0 ? { kind: "empty" } : { kind: "ready", records });
    } catch {
      setLoad({ kind: "failed" });
    }
  }, [projectId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <div className="evidence" aria-live="polite">
      {load.kind === "loading" ? <StateMessage kind="loading" /> : null}

      {load.kind === "empty" ? (
        <StateMessage empty={{ title: EVIDENCE_COPY.emptyTitle, body: EVIDENCE_COPY.emptyBody }}>
          <button type="button" className="state__retry" onClick={() => void refresh()}>
            Check again
          </button>
        </StateMessage>
      ) : null}

      {load.kind === "failed" ? (
        <EvidenceFailure status={load.status} code={load.code} onRetry={() => void refresh()} />
      ) : null}

      {load.kind === "ready" ? (
        <EvidenceList
          records={load.records}
          selected={selected}
          onSelect={setSelected}
          onRefresh={() => void refresh()}
        />
      ) : null}

      {selected ? (
        <EvidenceInspector record={selected} onClose={() => setSelected(null)} />
      ) : null}
    </div>
  );
}

function EvidenceFailure({
  status,
  code,
  onRetry,
}: {
  status?: number;
  code?: string;
  onRetry: () => void;
}) {
  // The #315 classifier owns the status → kind mapping; the copy is fixed
  // and free of internals.
  const { kind } = classifyFailure({ status, code: code === "api_not_configured" ? undefined : code });
  return (
    <StateMessage kind={kind}>
      <button type="button" className="state__retry" onClick={onRetry}>
        Check again
      </button>
    </StateMessage>
  );
}

function EvidenceList({
  records,
  selected,
  onSelect,
  onRefresh,
}: {
  records: EvidenceRecord[];
  selected: EvidenceRecord | null;
  onSelect: (record: EvidenceRecord) => void;
  onRefresh: () => void;
}) {
  const rows: EvidenceListRow[] = evidenceListRows(records);
  return (
    <div className="evidence__list">
      <table className="evidence__table">
        <caption className="evidence__caption">{EVIDENCE_COPY.listCaption}</caption>
        <thead>
          <tr>
            <th scope="col">Evidence ID</th>
            <th scope="col">Tool</th>
            <th scope="col">Artifact SHA-256</th>
            <th scope="col">Result hash</th>
            <th scope="col">Signed at</th>
            <th scope="col">
              <span className="visually-hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {records.map((record, index) => {
            const row = rows[index];
            return (
              <tr
                key={record.evidence_id}
                className={selected?.evidence_id === record.evidence_id ? "evidence__row--selected" : undefined}
              >
                <td>
                  <CopyIdentifier label="Evidence ID" value={record.evidence_id} inline />
                </td>
                <td>{row.tool}</td>
                <td>
                  <CopyIdentifier label="Artifact SHA-256" value={record.artifact_sha256} inline />
                </td>
                <td>
                  <CopyIdentifier label="Result hash" value={record.result_hash} inline />
                </td>
                <td>{row.signedAt ?? "Not returned"}</td>
                <td>
                  <button
                    type="button"
                    className="state__retry"
                    onClick={() => onSelect(record)}
                    aria-expanded={selected?.evidence_id === record.evidence_id}
                  >
                    Inspect
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <button type="button" className="state__retry" onClick={onRefresh}>
        Check again
      </button>
    </div>
  );
}

function EvidenceInspector({ record, onClose }: { record: EvidenceRecord; onClose: () => void }) {
  return (
    <section className="evidence__inspector" aria-label={`Evidence ${record.evidence_id}`}>
      <div className="evidence__inspector-head">
        <h3 className="sec__title">Inspector</h3>
        <button type="button" className="state__retry" onClick={onClose}>
          Close
        </button>
      </div>

      {/* All provenance/signing metadata the record carries; the row labels
          are the contract's field names in display form. */}
      <EvidenceIntegrityMetadata
        evidence={{
          evidenceId: record.evidence_id,
          permitJti: record.permit_jti,
          artifactSha256: record.artifact_sha256,
          resultHash: record.result_hash,
          toolName: record.tool_name,
          signerKid: record.signer_kid,
          signedAt: record.signed_at,
        }}
      />

      <div className="evidence__signature">
        <SignatureStatus status={evidenceSignatureView()} />
        <p className="sec__detail">{EVIDENCE_COPY.verificationUnavailable}</p>
      </div>
    </section>
  );
}
