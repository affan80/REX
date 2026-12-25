// Upload receipt builder tests (issue #311): displayed values come from the
// upload response, client-supplied metadata is labelled, and missing optional
// metadata renders an explicit "not returned" instead of a fabricated value.
import { describe, it } from "node:test";
import { match, strictEqual } from "node:assert";

import {
  RECEIPT_COPY,
  type ApiUploadResult,
  receiptRows,
  stripStorageKey,
} from "../src/lib/artifact-upload.ts";

const FULL: ApiUploadResult = {
  artifact_id: "0f0e0d0c-0b0a-49f8-8765-432109876543",
  project_id: "01020304-0506-47f8-890a-bcdef0123456",
  sha256: "ab".repeat(32),
  size: 5,
  storage_key: "projects/0102/artifacts/internal",
};

describe("upload receipt rows (issue #311)", () => {
  it("renders every server-confirmed field from the response", () => {
    const rows = receiptRows(stripStorageKey(FULL, "11111111-2222-4333-8444-555566667777"), {
      filename: "benign-fixture.txt",
      mimeType: "text/plain",
    });
    const byLabel = new Map(rows.map((row) => [row.label, row]));
    strictEqual(byLabel.get("Artifact ID")?.value, FULL.artifact_id);
    strictEqual(byLabel.get("Project ID")?.value, FULL.project_id);
    strictEqual(byLabel.get("SHA-256")?.value, FULL.sha256);
    strictEqual(byLabel.get("Size")?.value, "5 bytes");
    strictEqual(byLabel.get("Correlation ID")?.value, "11111111-2222-4333-8444-555566667777");
    for (const label of ["Artifact ID", "Project ID", "SHA-256", "Size", "Correlation ID"]) {
      strictEqual(byLabel.get(label)?.section, "server", label);
      strictEqual(byLabel.get(label)?.copyable, true, label);
    }
    // Client-supplied rows exist and are labelled as such.
    strictEqual(byLabel.get("Filename (client-supplied)")?.section, "client");
    strictEqual(byLabel.get("Reported type (client-supplied)")?.section, "client");
  });

  it("covers missing optional metadata with an explicit not-returned placeholder", () => {
    const rows = receiptRows({}, {});
    for (const [label, value] of [
      ["Artifact ID", "Not returned by the API"],
      ["Project ID", "Not returned by the API"],
      ["SHA-256", "Not returned by the API"],
      ["Size", "Not returned by the API"],
      ["Correlation ID", "Not returned by the API"],
    ]) {
      const row = rows.find((candidate) => candidate.label === label);
      strictEqual(row?.value, value, label);
      strictEqual(Boolean(row?.copyable), false, `${label} must not offer copying of an absent value`);
    }
    strictEqual(rows.some((row) => row.section === "client"), false);
  });

  it("never renders the storage key, even from a loose object", () => {
    // A caller passing the raw API body (storage_key included) cannot leak it
    // through the receipt: the builder reads only the known identity fields.
    const rows = receiptRows({ ...FULL, request_id: "r" } as never, { filename: "x.txt" });
    strictEqual(JSON.stringify(rows).includes("storage_key"), false);
    strictEqual(JSON.stringify(rows).includes("projects/0102"), false);
    strictEqual(rows.find((row) => row.label === "storage_key"), undefined);
  });

  it("omits empty client-supplied fields instead of inventing them", () => {
    const rows = receiptRows(stripStorageKey(FULL, "r"), { filename: "", mimeType: undefined });
    strictEqual(rows.some((row) => row.section === "client"), false);
  });
});

describe("receipt copy (issue #311)", () => {
  it("states the receipt is not persisted and no read endpoint exists", () => {
    match(RECEIPT_COPY.persistence, /only from the upload response/);
    match(RECEIPT_COPY.persistence, /no artifact read endpoint/);
    match(RECEIPT_COPY.persistence, /Keep the SHA-256/);
  });

  it("labels the stored bytes untrusted and the client values unconfirmed", () => {
    match(RECEIPT_COPY.untrusted, /untrusted/);
    match(RECEIPT_COPY.clientNote, /not confirmed by the API/);
  });
});
