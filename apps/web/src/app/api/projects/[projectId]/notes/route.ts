// GET + POST /api/projects/[projectId]/notes — same-origin relays for the
// project-scoped research notes (issue #309).
//
// Same architecture as the evidence relay (#312) and the upload relay (#310):
// the browser cannot call the API directly (no CORS; CSP `connect-src 'self'`)
// and must never hold the API credential, so these handlers perform the calls
// server-side and return the contract's response unchanged. The two operations
// are exactly the two the verified contract offers
// (services/api/src/rex_api/notes.py, OpenAPI `/v1/projects/{project_id}/notes`):
//
//   GET  /v1/projects/{project_id}/notes?limit=&cursor=  → NotePage
//   POST /v1/projects/{project_id}/notes  {body: string} → 201 Note
//
// The project ID in the URL is an untrusted locator: every authorization
// decision stays with the API (401/403 render as first-class states). The
// composed body is validated against the contract's `NoteIn` (1–2000 chars)
// before anything is forwarded; pagination parameters are forwarded only when
// well-formed (limit 1–100, cursor ≤ 512). Error responses are reduced to
// {status, code, request_id}; nothing is cached across project boundaries.

import { validateNoteBody } from "@/lib/notes";

export const dynamic = "force-dynamic";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** The contract's pagination bounds (notes.py LimitQuery / CursorQuery). */
const LIMIT_PATTERN = /^[1-9][0-9]{0,2}$/;
const CURSOR_MAX_LENGTH = 512;

function failure(status: number, code: string, requestId: string): Response {
  return Response.json(
    { status, code, request_id: requestId },
    { status, headers: { "cache-control": "no-store" } },
  );
}

function relayHeaders(requestId: string, contentType?: string): Record<string, string> {
  const headers: Record<string, string> = {
    accept: "application/json",
    "x-request-id": requestId,
  };
  if (contentType) headers["content-type"] = contentType;
  // The deployment's API credential, server-side only (the #312 relay
  // convention; REX_API_UPLOAD_TOKEN remains the accepted fallback).
  const token = process.env.REX_API_TOKEN ?? process.env.REX_API_UPLOAD_TOKEN;
  if (token) headers.authorization = `Bearer ${token}`;
  return headers;
}

/**
 * Reduce every upstream non-2xx to {status, code, request_id}. The API's own
 * error envelope is ApiError {code, message, request_id}; FastAPI request
 * validation (422) speaks `detail` instead. Only a well-shaped lowercase
 * identifier is forwarded as the code — anything else is the generic
 * "api_error" the failure classifier already understands.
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

export async function GET(
  request: Request,
  context: { params: Promise<{ projectId: string }> },
): Promise<Response> {
  const requestId = crypto.randomUUID();
  const { projectId } = await context.params;

  if (!UUID_PATTERN.test(projectId)) {
    return failure(400, "invalid_project_id", requestId);
  }

  const baseUrl = process.env.REX_API_BASE_URL;
  if (!baseUrl) {
    // Honest refusal: without an API origin there is nothing to list, and a
    // fake empty list would read as "no notes exist".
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
    upstream = await fetch(`${baseUrl}/v1/projects/${projectId}/notes${query}`, {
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

export async function POST(
  request: Request,
  context: { params: Promise<{ projectId: string }> },
): Promise<Response> {
  const requestId = crypto.randomUUID();
  const { projectId } = await context.params;

  if (!UUID_PATTERN.test(projectId)) {
    return failure(400, "invalid_project_id", requestId);
  }

  const baseUrl = process.env.REX_API_BASE_URL;
  if (!baseUrl) {
    // Honest refusal: a note that cannot reach the API is not "added", and a
    // fake success would invent project history.
    return failure(503, "api_not_configured", requestId);
  }

  const parsed = (await request.json().catch(() => null)) as { body?: unknown } | null;
  if (!parsed || typeof parsed !== "object") {
    return failure(400, "invalid_body", requestId);
  }
  let noteIn: { body: string };
  try {
    noteIn = validateNoteBody(parsed.body as string);
  } catch {
    // Refused here with the contract's own bounds; the composer shows why.
    return failure(400, "invalid_body", requestId);
  }

  let upstream: Response;
  try {
    upstream = await fetch(`${baseUrl}/v1/projects/${projectId}/notes`, {
      method: "POST",
      headers: relayHeaders(requestId, "application/json"),
      body: JSON.stringify(noteIn),
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return failure(502, "api_unreachable", requestId);
  }

  if (upstream.status !== 201) {
    return await upstreamFailure(upstream, requestId);
  }

  const body = await upstream.text();
  return new Response(body, {
    status: 201,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-request-id": upstream.headers.get("x-request-id") ?? requestId,
    },
  });
}
