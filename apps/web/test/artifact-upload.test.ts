// Artifact upload logic tests (issue #310): the outcome table, the size
// guidance boundaries, the header sanitizer, and the response strip that
// keeps the internal storage key out of the browser. Benign fixtures only —
// every payload below is a plain object or a tiny string.
import { describe, it } from "node:test";
import { deepEqual, match, ok, strictEqual } from "node:assert";

import {
  MAX_UPLOAD_BYTES,
  type ApiUploadResult,
  classifyUploadOutcome,
  formatBytes,
  sanitizeFilenameHeader,
  sizeGuidance,
  stripStorageKey,
  uploadOutcomeView,
} from "../src/lib/artifact-upload.ts";

describe("upload outcome classification (issue #310)", () => {
  it("maps every documented API status to its own state", () => {
    strictEqual(classifyUploadOutcome(201), "stored");
    strictEqual(classifyUploadOutcome(400), "invalid-identity");
    strictEqual(classifyUploadOutcome(401), "unauthorized");
    strictEqual(classifyUploadOutcome(403), "forbidden");
    strictEqual(classifyUploadOutcome(409), "duplicate");
    strictEqual(classifyUploadOutcome(413), "oversize");
    strictEqual(classifyUploadOutcome(429), "busy");
    strictEqual(classifyUploadOutcome(503), "not-ready");
    strictEqual(classifyUploadOutcome(504), "timeout");
    strictEqual(classifyUploadOutcome(500), "server");
    strictEqual(classifyUploadOutcome(502), "server");
  });

  it("maps transport failures and stays honest about the undocumented", () => {
    strictEqual(classifyUploadOutcome(0, "timeout"), "timeout");
    strictEqual(classifyUploadOutcome(0, "network_error"), "network");
    strictEqual(classifyUploadOutcome(undefined), "unknown");
    strictEqual(classifyUploadOutcome(418), "unknown");
    strictEqual(classifyUploadOutcome(302), "unknown");
  });

  it("gives every outcome fixed, actionable copy", () => {
    for (const outcome of [
      "unauthorized",
      "forbidden",
      "oversize",
      "duplicate",
      "busy",
      "invalid-identity",
      "not-ready",
      "server",
      "timeout",
      "network",
      "unknown",
    ] as const) {
      const view = uploadOutcomeView(outcome);
      match(view.label, /\S/);
      match(view.detail, /(try|wait|check|retry|sign|nothing|again)/i);
    }
  });

  it("labels success as stored, never analysed (acceptance criterion)", () => {
    const view = uploadOutcomeView("stored");
    match(view.label, /Stored successfully/);
    match(view.detail, /has not been analysed/);
    strictEqual(/analysing|analysis complete/i.test(view.detail), false);
  });
});

describe("size guidance (issue #310 task 2)", () => {
  it("accepts up to exactly the API's 2 GiB cap and refuses beyond", () => {
    strictEqual(sizeGuidance(MAX_UPLOAD_BYTES).ok, true);
    strictEqual(sizeGuidance(MAX_UPLOAD_BYTES + 1).ok, false);
    match(sizeGuidance(MAX_UPLOAD_BYTES + 1).detail ?? "", /2 GB/);
  });

  it("refuses empty or nonsensical sizes", () => {
    strictEqual(sizeGuidance(0).ok, false);
    strictEqual(sizeGuidance(-1).ok, false);
    strictEqual(sizeGuidance(Number.NaN).ok, false);
  });

  it("never claims authority over the server's validation", () => {
    // Guidance is advisory; the copy must not say the file was rejected by
    // the platform when the client refused it pre-flight.
    match(sizeGuidance(MAX_UPLOAD_BYTES + 1).detail ?? "", /before the upload starts/);
  });
});

describe("filename header sanitizer (issue #310)", () => {
  it("strips control characters, CR/LF and DEL", () => {
    strictEqual(sanitizeFilenameHeader("report\nContent-Length: 1\r\nX: y"), "reportContent-Length: 1X: y");
    strictEqual(sanitizeFilenameHeader("a\u0000b\u001fc\u007fd"), "abcd");
  });

  it("caps length and falls back to the contract default", () => {
    strictEqual(sanitizeFilenameHeader("x".repeat(300)).length, 256);
    strictEqual(sanitizeFilenameHeader(""), "artifact");
    strictEqual(sanitizeFilenameHeader(undefined), "artifact");
    strictEqual(sanitizeFilenameHeader("\u0000\n\r"), "artifact");
  });
});

describe("response strip (issue #310 task 7)", () => {
  it("never lets the storage key cross to the browser", () => {
    const apiResult: ApiUploadResult = {
      artifact_id: "0f0e0d0c-0b0a-49f8-8765-432109876543",
      project_id: "01020304-0506-47f8-890a-bcdef0123456",
      sha256: "aa".repeat(32),
      size: 1024,
      storage_key: "projects/0102/artifacts/0f0e",
    };
    const browser = stripStorageKey(apiResult, "11111111-2222-4333-8444-555566667777");
    deepEqual(Object.keys(browser).toSorted(), ["artifact_id", "project_id", "request_id", "sha256", "size"]);
    strictEqual(JSON.stringify(browser).includes("projects/0102"), false);
    ok(browser.sha256 === apiResult.sha256);
    ok(browser.size === apiResult.size);
  });
});

describe("byte formatting (issue #310)", () => {
  it("renders sizes readably and handles junk", () => {
    strictEqual(formatBytes(0), "0 B");
    strictEqual(formatBytes(1023), "1023 B");
    strictEqual(formatBytes(1024), "1.0 KiB");
    strictEqual(formatBytes(MAX_UPLOAD_BYTES), "2.0 GiB");
    strictEqual(formatBytes(Number.NaN), "unknown size");
  });
});
