// Artifact upload logic and fixed copy (issue #310).
//
// The browser never talks to the API directly (no CORS; CSP `connect-src
// 'self'`) and never holds credentials: the same-origin route handler at
// /api/projects/[projectId]/artifacts streams to the API server-side. This
// module holds the pure parts — outcome classification, size guidance,
// header sanitization, and the response strip that keeps the internal
// storage key out of the browser — so tests pin them without a server.
//
// Contract (verified in services/api/src/rex_api/artifacts.py, matrix §3):
// POST /v1/projects/{project_id}/artifacts, application/octet-stream,
// x-rex-artifact-id required (400), x-rex-filename optional (default
// "artifact"), 429 when the project's upload budget is busy, 413 over 2 GiB,
// 409 when the artifact ID already exists, 401/403 from the authorizer,
// 201 {artifact_id, project_id, sha256, size, storage_key}.

/** The API's hard cap (service-kit ingestion.py); client-side guidance only. */
export const MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024;

export type UploadOutcome =
  | "stored"
  | "unauthorized" // 401: the deployment's API credential is missing/invalid
  | "forbidden" // 403: not allowed for this project (server is authoritative)
  | "oversize" // 413: over the 2 GiB cap
  | "duplicate" // 409: the artifact ID already exists for this project
  | "busy" // 429: the project's concurrent-upload budget is in use
  | "invalid-identity" // 400: missing artifact identity or length mismatch
  | "not-ready" // 503: API starting or a dependency is down
  | "server" // 5xx otherwise
  | "timeout" // 504 from the API's request window
  | "network" // the request never produced a response
  | "unknown";

export const UPLOAD_OUTCOME_COPY: Record<
  Exclude<UploadOutcome, "stored">,
  { label: string; detail: string }
> = {
  unauthorized: {
    label: "Sign in required",
    detail: "The API did not accept this deployment's credential. Sign in again or check the deployment configuration.",
  },
  forbidden: {
    label: "Not allowed",
    detail: "This account is not allowed to ingest artifacts into this project. Check with the project owner.",
  },
  oversize: {
    label: "Too large",
    detail: "The artifact exceeds the 2 GB limit. Nothing was stored.",
  },
  duplicate: {
    label: "Artifact ID already in use",
    detail: "An artifact with this ID already exists in the project. Nothing was overwritten; retry with a fresh upload.",
  },
  busy: {
    label: "Uploads busy",
    detail: "The project already has the maximum number of uploads in flight. Wait a moment and try again.",
  },
  "invalid-identity": {
    label: "Upload could not be accepted",
    detail: "The request was missing a required artifact identity. Retry the upload.",
  },
  "not-ready": {
    label: "The service is starting",
    detail: "The API is not ready yet. Wait a moment and try again.",
  },
  server: {
    label: "Storage failed",
    detail: "The platform hit an unexpected error while storing the artifact. Nothing was stored; try again.",
  },
  timeout: {
    label: "The upload took too long",
    detail: "The API's time window closed before the upload finished. Nothing was stored; try again.",
  },
  network: {
    label: "Cannot reach the platform",
    detail: "The request did not go through. Check your connection and try again.",
  },
  unknown: {
    label: "Upload did not complete",
    detail: "The result could not be determined. Nothing was stored; try again.",
  },
};

export const STORED_COPY = {
  label: "Stored successfully",
  detail: "The artifact is stored with a content hash. It has not been analysed — analysis starts only when a job runs.",
};

/** Client-side guidance only; the server's validation stays authoritative. */
export function sizeGuidance(bytes: number): { ok: boolean; detail?: string } {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return { ok: false, detail: "Select a non-empty file." };
  }
  if (bytes > MAX_UPLOAD_BYTES) {
    return { ok: false, detail: "This file exceeds the 2 GB limit before the upload starts." };
  }
  return { ok: true };
}

/**
 * Sanitize a caller-supplied filename for the x-rex-filename header: header
 * values cannot carry control characters or newlines, and hostile names are
 * data, never instructions.
 */
export function sanitizeFilenameHeader(raw: string | undefined | null): string {
  const cleaned = (raw ?? "")
    .split("")
    .filter((char) => {
      const code = char.charCodeAt(0);
      return code >= 32 && code !== 127;
    })
    .join("")
    .slice(0, 256)
    .trim();
  return cleaned || "artifact";
}

/** The exact 201 body the API returns (storage_key is internal). */
export type ApiUploadResult = {
  artifact_id: string;
  project_id: string;
  sha256: string;
  size: number;
  storage_key?: string;
};

/** What the browser may see: the API's identity fields, never the storage key. */
export type BrowserUploadResult = {
  artifact_id: string;
  project_id: string;
  sha256: string;
  size: number;
  /** Correlation id to quote when asking for help (safe by contract). */
  request_id: string;
};

export function stripStorageKey(result: ApiUploadResult, requestId: string): BrowserUploadResult {
  return {
    artifact_id: result.artifact_id,
    project_id: result.project_id,
    sha256: result.sha256,
    size: result.size,
    request_id: requestId,
  };
}

/**
 * Classify an upload attempt. Statuses map to the API's documented codes;
 * anything undocumented stays "unknown" instead of inventing a verdict.
 */
export function classifyUploadOutcome(status: number | undefined, code?: string): UploadOutcome {
  if (status === 201) return "stored";
  if (status === 400) return "invalid-identity";
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 409) return "duplicate";
  if (status === 413) return "oversize";
  if (status === 429) return "busy";
  if (status === 503) return "not-ready";
  if (status === 504) return "timeout";
  if (typeof status === "number" && status >= 500) return "server";
  if (status === 0) return code === "timeout" ? "timeout" : "network";
  return "unknown";
}

export function uploadOutcomeView(outcome: UploadOutcome): { label: string; detail: string } {
  if (outcome === "stored") return STORED_COPY;
  return UPLOAD_OUTCOME_COPY[outcome];
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "unknown size";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB"];
  let value = bytes;
  let unit = "B";
  for (const next of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = next;
  }
  return `${value >= 100 ? Math.round(value) : value.toFixed(1)} ${unit}`;
}

// ---------------------------------------------------------------------
// Upload receipt (issue #311): the authoritative metadata from the 201
// response, clearly separated from client-supplied naming. The receipt
// exists only inside the upload response — there is no artifact read
// endpoint — so the copy must say so instead of implying persistence.
// ---------------------------------------------------------------------

export type ReceiptClientSupplied = {
  filename?: string;
  mimeType?: string;
};

export type ReceiptRow = {
  section: "server" | "client";
  label: string;
  /** The value when the API returned it; absent rows render a "not returned" placeholder. */
  value?: string;
  mono?: boolean;
  copyable?: boolean;
};

export const RECEIPT_NOT_RETURNED = "Not returned by the API";

/** Rows for the receipt: server-confirmed first, client-supplied labelled as such. */
export function receiptRows(
  result: Partial<BrowserUploadResult>,
  clientSupplied: ReceiptClientSupplied = {},
): ReceiptRow[] {
  const rows: ReceiptRow[] = [];
  const serverRow = (label: string, value: string | number | undefined, mono = false): void => {
    if (value === undefined || value === null || value === "") {
      rows.push({ section: "server", label, value: RECEIPT_NOT_RETURNED });
      return;
    }
    rows.push({ section: "server", label, value: String(value), mono, copyable: mono });
  };
  serverRow("Artifact ID", result.artifact_id, true);
  serverRow("Project ID", result.project_id, true);
  serverRow("SHA-256", result.sha256, true);
  serverRow("Size", result.size !== undefined ? `${result.size} bytes` : undefined, true);
  serverRow("Correlation ID", result.request_id, true);
  // storage_key is internal by contract and is never rendered, even if a
  // caller passes a loose object: the builder reads only known fields.
  if (clientSupplied.filename) {
    rows.push({ section: "client", label: "Filename (client-supplied)", value: clientSupplied.filename });
  }
  if (clientSupplied.mimeType) {
    rows.push({ section: "client", label: "Reported type (client-supplied)", value: clientSupplied.mimeType });
  }
  return rows;
}

export const RECEIPT_COPY = {
  untrusted: "The stored bytes are untrusted content: they are hashed and stored exactly as received, never parsed or previewed here.",
  persistence:
    "This receipt comes only from the upload response; there is no artifact read endpoint, so refreshing or leaving this page loses it. Keep the SHA-256 or artifact ID if you need the identity later.",
  clientNote: "Client-supplied values are typed by the browser and are not confirmed by the API.",
};
