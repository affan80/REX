// POST /api/projects/[projectId]/artifacts — the streaming upload relay
// (issue #310).
//
// Why this handler exists: the browser cannot call the API directly (no CORS
// on the API; the web CSP is `connect-src 'self'`) and must never hold the
// API credential. The handler streams the request body to the API
// server-side with the exact contract verified in
// services/api/src/rex_api/artifacts.py:
//
//   POST /v1/projects/{project_id}/artifacts
//   content-type: application/octet-stream
//   x-rex-artifact-id: <client-generated UUID, required>
//   x-rex-filename: <sanitized caller name, default "artifact">
//   Authorization: Bearer <REX_API_UPLOAD_TOKEN, server-side only>
//
// The API's 201 body carries the internal storage_key; this relay strips it
// before answering the browser (issue #310 task 7) and forwards only the
// safe correlation id. Nothing is buffered: bytes flow straight through.

import { classifyUploadOutcome, sanitizeFilenameHeader, stripStorageKey, type ApiUploadResult } from "@/lib/artifact-upload";

export const dynamic = "force-dynamic";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A well-shaped lowercase error-code identifier, or null. */
function asCode(value: unknown): string | null {
  return typeof value === "string" && /^[a-z][a-z0-9_]*$/.test(value) ? value : null;
}

function failure(status: number, code: string, requestId: string): Response {
  return Response.json(
    { status, code, request_id: requestId },
    { status, headers: { "cache-control": "no-store" } },
  );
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

  const artifactId = new URL(request.url).searchParams.get("artifact_id") ?? "";
  if (!UUID_PATTERN.test(artifactId)) {
    // The API requires the identity header; refuse before spooling a byte.
    return failure(400, "missing_artifact_identity", requestId);
  }

  const baseUrl = process.env.REX_API_BASE_URL;
  if (!baseUrl) {
    // No API origin configured: the honest answer is a refusal, not a fake
    // success. The upload screen renders this as an unknown/unavailable state.
    return failure(503, "api_not_configured", requestId);
  }

  if (!request.body) {
    return failure(400, "empty_body", requestId);
  }

  const filename = sanitizeFilenameHeader(new URL(request.url).searchParams.get("filename") ?? undefined);
  const headers: Record<string, string> = {
    "content-type": "application/octet-stream",
    "x-rex-artifact-id": artifactId,
    "x-rex-filename": filename,
    accept: "application/json",
    "x-request-id": requestId,
  };
  // The deployment's API credential, server-side only. REX_API_TOKEN is the
  // general relay credential (issue #312); REX_API_UPLOAD_TOKEN (issue #310)
  // remains accepted so existing deployments keep working.
  const token = process.env.REX_API_TOKEN ?? process.env.REX_API_UPLOAD_TOKEN;
  if (token) headers.authorization = `Bearer ${token}`;

  let upstream: Response;
  try {
    // Node/undici: a streaming request body requires `duplex: "half"`, which
    // lib.dom's RequestInit omits; cast instead of fighting the merge.
    const init = {
      method: "POST",
      headers,
      body: request.body,
      duplex: "half",
      // The API owns the upload window (3600 s route window, issue #273);
      // imposing a shorter timeout here would cut legitimate large uploads.
      redirect: "error",
      cache: "no-store",
    } as unknown as Parameters<typeof fetch>[1];
    upstream = await fetch(`${baseUrl}/v1/projects/${projectId}/artifacts`, init);
  } catch {
    return failure(502, "api_unreachable", requestId);
  }

  if (upstream.status !== 201) {
    // The API's error envelope is ApiError {code, message, request_id} (issue #418
    // canonicalized every upload refusal); a pre-contract {"detail": ...} body is
    // still accepted so older deployments keep classifying. Anything else falls
    // back to the status-based outcome.
    const body = (await upstream.json().catch(() => null)) as
      | { code?: unknown; detail?: unknown; message?: unknown }
      | null;
    const code =
      asCode(body?.code) ?? asCode(body?.detail) ?? asCode(body?.message) ?? classifyUploadOutcome(upstream.status);
    return failure(upstream.status, code, upstream.headers.get("x-request-id") ?? requestId);
  }

  const parsed = (await upstream.json().catch(() => null)) as ApiUploadResult | null;
  if (!parsed || typeof parsed.sha256 !== "string" || typeof parsed.size !== "number") {
    return failure(502, "api_response_invalid", requestId);
  }
  const apiRequestId = upstream.headers.get("x-request-id") ?? requestId;
  return Response.json(stripStorageKey(parsed, apiRequestId), {
    status: 200,
    headers: { "cache-control": "no-store" },
  });
}
