// GET /api/projects — the same-origin relay for the authoritative,
// caller-scoped project directory (issue #419).
//
// Same architecture as the notes/evidence/upload relays: the browser cannot
// call the API directly (no CORS; CSP `connect-src 'self'`) and must never
// hold the API credential, so this handler performs the call server-side and
// returns the contract's response unchanged. The one operation is exactly
// the one the verified contract offers to the directory
// (services/api/src/rex_api/projects.py list_projects, OpenAPI
// `GET /v1/projects`):
//
//   GET /v1/projects?limit=&cursor=  →  ProjectPage
//
// Create/edit/archive and membership management are out of scope here (the
// issue's out-of-scope list): the relay speaks read-only. Pagination
// parameters are forwarded only when well-formed (limit 1–100, cursor
// ≤ 512). Error responses are reduced to {status, code, request_id}; nothing
// is cached — the directory is caller-scoped and must never leak across
// identities.

export const dynamic = "force-dynamic";

/** The contract's pagination bounds (projects.py LimitQuery / CursorQuery). */
const LIMIT_PATTERN = /^[1-9][0-9]{0,2}$/;
const CURSOR_MAX_LENGTH = 512;

function failure(status: number, code: string, requestId: string): Response {
  return Response.json(
    { status, code, request_id: requestId },
    { status, headers: { "cache-control": "no-store" } },
  );
}

function relayHeaders(requestId: string): Record<string, string> {
  const headers: Record<string, string> = {
    accept: "application/json",
    "x-request-id": requestId,
  };
  // The deployment's API credential, server-side only (the relay convention;
  // REX_API_UPLOAD_TOKEN remains the accepted fallback).
  const token = process.env.REX_API_TOKEN ?? process.env.REX_API_UPLOAD_TOKEN;
  if (token) headers.authorization = `Bearer ${token}`;
  return headers;
}

/**
 * Reduce every upstream non-2xx to {status, code, request_id}. The API's own
 * error envelope is ApiError {code, message, request_id}; FastAPI request
 * validation (422) speaks `detail` instead. Only a well-shaped lowercase
 * identifier is forwarded as the code — anything else is the generic
 * "api_error" the failure classifier already understands. The code is what
 * lets the directory render the dev-wildcard refusal as its own honest
 * state instead of generic breakage.
 */
async function upstreamFailure(upstream: Response, requestId: string): Promise<Response> {
  const body = (await upstream.json().catch(() => null)) as { code?: unknown; detail?: unknown } | null;
  const candidates = [body?.code, body?.detail];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && /^[a-z][a-z0-9_]*$/.test(candidate)) {
      return failure(upstream.status, candidate, upstream.headers.get("x-request-id") ?? requestId);
    }
  }
  return failure(upstream.status, "api_error", upstream.headers.get("x-request-id") ?? requestId);
}

export async function GET(request: Request): Promise<Response> {
  const requestId = crypto.randomUUID();

  const baseUrl = process.env.REX_API_BASE_URL;
  if (!baseUrl) {
    // Honest refusal: without an API origin there is no directory, and a
    // fake empty list would read as "no projects exist".
    return failure(503, "api_not_configured", requestId);
  }

  // Forward the contract's pagination parameters only when well-formed.
  const params = new URL(request.url).searchParams;
  const forward = new URLSearchParams();
  const limit = params.get("limit");
  if (limit !== null) {
    if (!LIMIT_PATTERN.test(limit) || Number(limit) > 100) {
      return failure(400, "invalid_query", requestId);
    }
    forward.set("limit", limit);
  }
  const cursor = params.get("cursor");
  if (cursor !== null) {
    if (cursor.length === 0 || cursor.length > CURSOR_MAX_LENGTH) {
      return failure(400, "invalid_query", requestId);
    }
    forward.set("cursor", cursor);
  }
  const query = forward.size > 0 ? `?${forward.toString()}` : "";

  let upstream: Response;
  try {
    upstream = await fetch(`${baseUrl}/v1/projects${query}`, {
      headers: relayHeaders(requestId),
      redirect: "error",
      cache: "no-store",
      // Read-only; the API's own request window applies.
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return failure(502, "api_unreachable", requestId);
  }

  if (upstream.status !== 200) {
    return await upstreamFailure(upstream, requestId);
  }

  const body = await upstream.text();
  return new Response(body, {
    status: 200,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-request-id": upstream.headers.get("x-request-id") ?? requestId,
    },
  });
}
