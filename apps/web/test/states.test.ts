// Shared state primitives guard (issue #315). The classifier maps API or
// network failures to typed states; the copy for every state is fixed,
// actionable, and free of internals. These tests fail if a state loses its
// copy or the classifier drifts from the issue's distinction list
// (network unavailable, API unhealthy, API not ready, 401, 403, validation,
// server error, not implemented).
import { describe, it } from "node:test";
import { deepEqual, match, strictEqual } from "node:assert";

import { FAILURE_COPY, classifyFailure, type FailureInput } from "../src/lib/failures.ts";

function classify(input: Partial<FailureInput>): string {
  return classifyFailure({ ...input }).kind;
}

describe("failure classification (issue #315)", () => {
  it("distinguishes 401 from 403", () => {
    strictEqual(classify({ status: 401 }), "unauthorized");
    strictEqual(classify({ status: 403 }), "forbidden");
  });

  it("distinguishes network unavailability from API health", () => {
    strictEqual(classify({ network: true }), "network");
    strictEqual(classify({ status: 503 }), "not-ready");
    strictEqual(classify({ status: 502 }), "server");
    strictEqual(classify({ status: 500 }), "server");
    strictEqual(classify({ status: 504 }), "server");
  });

  it("maps validation failures and server errors separately", () => {
    strictEqual(classify({ status: 400 }), "invalid");
    strictEqual(classify({ status: 422 }), "invalid");
    strictEqual(classify({ status: 413 }), "invalid");
  });

  it("prefers an explicit API error code over the status code", () => {
    strictEqual(classify({ status: 403, code: "invalid_cursor" }), "invalid");
  });

  it("never leaves a failure unclassified", () => {
    strictEqual(classify({}), "unknown");
    strictEqual(classify({ status: 418 }), "unknown");
    strictEqual(classify({ message: Error("boom") }), "unknown");
  });

  it("treats an Error without status as a network failure (fetch throws)", () => {
    strictEqual(classify({ message: new TypeError("fetch failed") }), "network");
  });

  it("recognizes the not-implemented marker as its own state", () => {
    strictEqual(classify({ code: "not_implemented" }), "not-implemented");
    strictEqual(classify({ status: 404, code: "not_implemented" }), "not-implemented");
  });

  it("recognizes the dev-wildcard directory refusal as its own state (issue #419)", () => {
    strictEqual(classify({ status: 400, code: "wildcard_not_enumerable" }), "wildcard");
    strictEqual(classify({ code: "wildcard_not_enumerable" }), "wildcard");
    // A plain 400 stays "invalid" — the wildcard state is code-scoped.
    strictEqual(classify({ status: 400 }), "invalid");
  });
});

describe("failure copy (issue #315)", () => {
  it("has a title and a body for every classified state", () => {
    deepEqual(
      Object.keys(FAILURE_COPY).toSorted(),
      [
        "forbidden",
        "invalid",
        "network",
        "not-implemented",
        "not-ready",
        "server",
        "unauthorized",
        "unknown",
        "wildcard",
      ].toSorted(),
    );
    for (const [kind, copy] of Object.entries(FAILURE_COPY)) {
      match(copy.title, /\S/, `${kind} title`);
      match(copy.body, /\S/, `${kind} body`);
      match(copy.body, /(Try|wait|sign|check|again|later|exist)/i, `${kind} body is actionable`);
    }
  });

  it("describes the wildcard directory refusal without internals (issue #419)", () => {
    const copy = FAILURE_COPY.wildcard;
    match(copy.title, /directory|project/i);
    match(copy.body, /enumerate|directory/i);
    match(copy.body, /(try|check|open|again|later)/i, "the wildcard body is actionable");
    match(copy.body, /direct link|directly/i, "the wildcard body names the way in");
  });

  it("never leaks internals into user-visible copy", () => {
    const forbidden: RegExp[] = [
      /token/i,
      /secret/i,
      /stack/i,
      /exception/i,
      /trace/i,
      /storage/i,
      /Bearer/i,
      /REX_SESSION/i,
      /cookie/i,
    ];
    for (const [kind, copy] of Object.entries(FAILURE_COPY)) {
      const visible = `${copy.title} ${copy.body}`;
      for (const pattern of forbidden) {
        if (pattern.test(visible)) {
          throw new Error(`${kind} copy leaks internals via /${pattern.source}/`);
        }
      }
    }
  });
});
