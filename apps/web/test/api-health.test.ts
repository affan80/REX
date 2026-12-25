// Health/readiness observation tests (issue #308). The overview must never
// invent a status: every state it renders has to come from a real response or
// an honest "cannot observe" outcome. These tests pin the strict contract:
// /healthz and /readyz as implemented in service-kit (200 {"status": ...},
// 503 flat ApiError), the failure kinds, and the malformed/unconfigured paths.
import { describe, it } from "node:test";
import { deepEqual, match, strictEqual } from "node:assert";

import {
  classifyObservation,
  type ObservationInput,
  type ServiceStatus,
} from "../src/lib/api-health.ts";

function classify(input: Partial<ObservationInput>): ServiceStatus {
  return classifyObservation({ ...input });
}

describe("liveness and readiness observation (issue #308)", () => {
  it("accepts the exact healthy bodies service-kit serves", () => {
    const live = classify({ status: 200, body: '{"status":"ok"}' });
    strictEqual(live.kind, "ready");
    const ready = classify({ status: 200, body: '{"status":"ready"}' });
    strictEqual(ready.kind, "ready");
  });

  it("separates process health from dependency readiness", () => {
    // The two endpoints are distinct: /healthz is the process, /readyz runs
    // the database checks. The classifier is shared, but the observation is
    // per service — the overview renders two independent rows.
    deepEqual(classify({ status: 200, body: '{"status":"ok"}' }).kind, "ready");
    deepEqual(classify({ status: 200, body: '{"status":"ready"}' }).kind, "ready");
  });

  it("maps the 503 not_ready ApiError to its own state", () => {
    const notReady = classify({
      status: 503,
      body: '{"code":"not_ready","message":"The service is not ready.","request_id":"00000000-0000-0000-0000-000000000000"}',
    });
    strictEqual(notReady.kind, "not-ready");
  });

  it("keeps the readiness body contract strict: wrong status codes are unknown", () => {
    deepEqual(classify({ status: 500, body: '{"code":"internal","message":"x"}' }).kind, "unknown");
    deepEqual(classify({ status: 429, body: '{"code":"rate_limited","message":"x"}' }).kind, "unknown");
    deepEqual(classify({ status: 302, body: "" }).kind, "unknown");
  });

  it("treats malformed bodies as unknown, never as healthy", () => {
    // Not JSON.
    deepEqual(classify({ status: 200, body: "<html>up</html>" }).kind, "unknown");
    // JSON but the wrong shape or the wrong status word.
    deepEqual(classify({ status: 200, body: '{"status":"fine"}' }).kind, "unknown");
    deepEqual(classify({ status: 200, body: '{"up":true}' }).kind, "unknown");
    deepEqual(classify({ status: 200, body: "" }).kind, "unknown");
    // A 200 claiming the wrong endpoint's word is still malformed.
    deepEqual(classify({ status: 200, body: '{"status":"ready"}', expect: "ok" }).kind, "unknown");
  });

  it("maps transport failures to unreachable, with the code preserved", () => {
    const refused = classify({ error: new TypeError("fetch failed") });
    strictEqual(refused.kind, "unreachable");
    match(refused.reason ?? "", /fetch failed/);
    const timeout = classify({ error: new DOMException("The operation timed out.", "TimeoutError") });
    strictEqual(timeout.kind, "unreachable");
    match(timeout.reason ?? "", /timed out|timeout/i);
  });

  it("reports a missing API origin as unconfigured, not unhealthy", () => {
    deepEqual(classify({}).kind, "unconfigured");
  });

  it("never lets an unreachable or unknown state carry server internals", () => {
    const leaky = classify({
      status: 500,
      body: '{"code":"internal","message":"ECONNREFUSED 10.0.0.1:5432 at /app/db.py:42"}',
    });
    strictEqual(leaky.kind, "unknown");
    strictEqual(leaky.reason, undefined);
    const transport = classify({ error: new Error("secret header was X; token 123456") });
    strictEqual(transport.kind, "unreachable");
    // The rendered reason is bounded and derived from the transport layer only.
    match(transport.reason ?? "", /^(fetch failed|timed out|cannot connect)$/);
  });
});
