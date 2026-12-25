// Server-side observation of the API's infrastructure health endpoints
// (issue #308).
//
// Why this file exists and why it does not use the generated SDK: /healthz
// and /readyz are implemented by service-kit with `include_in_schema=False`
// (verified in docs/ui/frontend-capability-matrix.md), so they are NOT in
// docs/api/openapi.json and the generated client has no methods for them.
// The browser cannot call the API directly either: the API declares no CORS
// and the web CSP is `connect-src 'self'`. The web app therefore observes
// these two routes server-side — from the same-origin /api/health handler —
// with plain fetch, and returns only classified states to the client.
//
// Contract (service-kit app.py, verified): GET /healthz -> 200 {"status":"ok"};
// GET /readyz -> 200 {"status":"ready"} or 503 with the flat ApiError body
// {"code":"not_ready", ...}. Anything else is classified "unknown": the
// overview never upgrades a response it does not understand into a claim.

export type ServiceStatusKind =
  | "ready" // the endpoint answered with its documented healthy body
  | "not-ready" // /readyz answered 503 with code "not_ready"
  | "unreachable" // the request never produced a usable response
  | "unknown" // an answer arrived but did not match the documented contract
  | "unconfigured"; // no API origin is configured for this deployment

export type ServiceStatus = {
  kind: ServiceStatusKind;
  /** When this process observed the state (ISO 8601); the API returns no timestamps. */
  observedAt: string;
  /** Bounded transport reason; set only for unreachable, never from response bodies. */
  reason?: "fetch failed" | "timed out" | "cannot connect";
};

export type ObservationInput = {
  /** HTTP status of the response, when one arrived. */
  status?: number;
  /** Response body text, when one arrived. */
  body?: string;
  /** The thrown error, when no usable response arrived. */
  error?: unknown;
  /** The status word this endpoint must return; both are accepted by default. */
  expect?: "ok" | "ready";
};

/** The healthy status words service-kit serves, and nothing else. */
const HEALTHY_WORDS = new Set(["ok", "ready"]);

function isTimeout(error: unknown): boolean {
  const name = (error as { name?: string } | null)?.name ?? "";
  return name === "AbortError" || name === "TimeoutError";
}

function isTypeError(error: unknown): boolean {
  return error instanceof TypeError;
}

/**
 * Classify one observation strictly. Unknown outcomes carry no detail: a
 * body this module cannot parse is never quoted, summarized or upgraded.
 */
export function classifyObservation(input: ObservationInput): ServiceStatus {
  const observedAt = new Date().toISOString();

  // Nothing was observed at all: no configured origin to ask.
  if (input.status === undefined && input.body === undefined && input.error === undefined) {
    return { kind: "unconfigured", observedAt };
  }

  if (input.error !== undefined) {
    const reason = isTimeout(input.error) ? ("timed out" as const) : isTypeError(input.error) ? ("fetch failed" as const) : ("cannot connect" as const);
    return { kind: "unreachable", observedAt, reason };
  }

  if (typeof input.status !== "number") {
    return { kind: "unknown", observedAt };
  }

  if (input.status === 503) {
    // The only documented unhealthy answer: the flat ApiError with code
    // "not_ready". Any other 503 body is not understood, so it stays unknown.
    try {
      const parsed: unknown = JSON.parse(input.body ?? "");
      if (
        parsed !== null &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        (parsed as { code?: unknown }).code === "not_ready"
      ) {
        return { kind: "not-ready", observedAt };
      }
    } catch {
      // fall through to unknown
    }
    return { kind: "unknown", observedAt };
  }

  if (input.status === 200) {
    try {
      const parsed: unknown = JSON.parse(input.body ?? "");
      const word = (parsed as { status?: unknown } | null)?.status;
      const allowed = input.expect ? [input.expect] : [...HEALTHY_WORDS];
      if (typeof word === "string" && allowed.includes(word)) {
        return { kind: "ready", observedAt };
      }
    } catch {
      // fall through to unknown
    }
    return { kind: "unknown", observedAt };
  }

  // Redirects, other error statuses, anything undocumented: unknown.
  return { kind: "unknown", observedAt };
}

/**
 * Validate the configured API origin with the same rules as the generated
 * SDK's transport: https, or http only for loopback origins; no credentials,
 * query or hash. Returns null when no usable origin is configured.
 */
export function normalizeApiBaseUrl(raw: string | undefined | null): string | null {
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  const loopback =
    url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]" || url.hostname === "::1";
  if (url.protocol === "http:" && !loopback) return null;
  if (url.username || url.password) return null;
  if (url.search || url.hash) return null;
  return url.origin;
}

const OBSERVATION_TIMEOUT_MS = 3_000;

async function observeEndpoint(
  endpoint: "healthz" | "readyz",
  baseUrl: string | null,
  fetchImpl: typeof fetch,
  expect?: "ok" | "ready",
): Promise<ServiceStatus> {
  if (!baseUrl) {
    return { kind: "unconfigured", observedAt: new Date().toISOString() };
  }
  try {
    const response = await fetchImpl(`${baseUrl}/${endpoint}`, {
      // Health must reflect this moment, never a cache or a redirect chain.
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(OBSERVATION_TIMEOUT_MS),
      headers: { accept: "application/json" },
    });
    const body = await response.text();
    return classifyObservation({ status: response.status, body, expect });
  } catch (error) {
    return classifyObservation({ error });
  }
}

export type ApiObservation = {
  /** True when an API origin was configured (regardless of reachability). */
  baseUrlConfigured: boolean;
  /** GET /healthz — the API process itself. */
  liveness: ServiceStatus;
  /** GET /readyz — dependency checks (database). */
  readiness: ServiceStatus;
};

/**
 * Observe both infrastructure endpoints. Exported for the /api/health route
 * handler; `fetchImpl` and `baseUrlRaw` are injectable for tests.
 */
export async function observeApiServices(
  fetchImpl: typeof fetch = fetch,
  baseUrlRaw: string | undefined | null = process.env.REX_API_BASE_URL,
): Promise<ApiObservation> {
  const baseUrl = normalizeApiBaseUrl(baseUrlRaw);
  const [liveness, readiness] = await Promise.all([
    observeEndpoint("healthz", baseUrl, fetchImpl, "ok"),
    observeEndpoint("readyz", baseUrl, fetchImpl, "ready"),
  ]);
  return { baseUrlConfigured: baseUrl !== null, liveness, readiness };
}
