// UploadReceipt (issue #311): the authoritative metadata panel from the
// upload response. Server-confirmed fields and client-supplied naming are
// visually separate; missing fields render an explicit "not returned"
// placeholder; the persistence limitation is stated because no artifact read
// endpoint exists. The receipt renders metadata only — no artifact bytes,
// no storage key, nothing invented.

import { CopyIdentifier } from "@/components/security/copy-identifier";
import {
  RECEIPT_COPY,
  RECEIPT_NOT_RETURNED,
  type BrowserUploadResult,
  type ReceiptClientSupplied,
  STORED_COPY,
  receiptRows,
} from "@/lib/artifact-upload";

export function UploadReceipt({
  result,
  clientSupplied = {},
}: {
  /** The relay's response: the API's identity fields, never the storage key. */
  result: Partial<BrowserUploadResult>;
  clientSupplied?: ReceiptClientSupplied;
}) {
  const rows = receiptRows(result, clientSupplied);
  const serverRows = rows.filter((row) => row.section === "server");
  const clientRows = rows.filter((row) => row.section === "client");
  return (
    <div className="receipt">
      <p className="upload__stored-label">{STORED_COPY.label}</p>
      <p className="upload__hint">{STORED_COPY.detail}</p>

      <dl className="upload__meta">
        {serverRows.map((row) => (
          <div className="upload__meta-row" key={row.label}>
            <dt>{row.label}</dt>
            <dd>
              {row.copyable && row.value ? (
                <CopyIdentifier label={row.label} value={row.value} />
              ) : (
                <span className={row.mono ? "sec__mono" : undefined}>{row.value ?? RECEIPT_NOT_RETURNED}</span>
              )}
            </dd>
          </div>
        ))}
      </dl>

      {clientRows.length > 0 ? (
        <>
          <dl className="upload__meta receipt__client">
            {clientRows.map((row) => (
              <div className="upload__meta-row" key={row.label}>
                <dt>{row.label}</dt>
                <dd>{row.value ?? RECEIPT_NOT_RETURNED}</dd>
              </div>
            ))}
          </dl>
          <p className="upload__hint">{RECEIPT_COPY.clientNote}</p>
        </>
      ) : null}

      <p className="upload__hint receipt__persistence">{RECEIPT_COPY.persistence}</p>
      <p className="upload__hint">{RECEIPT_COPY.untrusted}</p>
    </div>
  );
}
