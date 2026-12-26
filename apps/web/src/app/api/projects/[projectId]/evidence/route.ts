// GET /api/projects/[projectId]/evidence — same-origin relay for the
// evidence list (issue #312).
//
// Same architecture as the upload relay (#310): the browser cannot call the
// API directly (no CORS; CSP `connect-src 'self'`) and must never hold the
// API credential, so this handler performs the GET server-side and returns
// the response unchanged. Every field of `EvidenceOut` is a display field by
// contract (evidence_id, project_id, permit_jti, artifact_sha256, tool_name,
// result_hash, signed_at, signature, signer_kid) — nothing needs stripping.
// Error responses are reduced to {status, code, request_id}.

import { classifyUploadOutcome } from "@/lib/artifact-upload";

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
    // fake empty list would read as "no evidence exists".
    return failure(503, "api_not_configured", requestId);
  }

  const headers: Record<string, string> = {
    accept: "application/json",
    "x-request-id": requestId,
  };
  // The deployment's API credential, server-side only. REX_API_TOKEN is the
  // general relay credential; REX_API_UPLOAD_TOKEN (issue #310) remains
  // accepted so existing deployments keep working.
  const token = process.env.REX_API_TOKEN ?? process.env.REX_API_UPLOAD_TOKEN;
  if (token) headers.authorization = `Bearer ${token}`;

  let upstream: Response;
  try {
    upstream = await fetch(`${baseUrl}/v1/projects/${projectId}/evidence`, {
      headers,
      redirect: "error",
      cache: "no-store",
      // Read-only; the API's own request window applies.
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return failure(502, "api_unreachable", requestId);
  }

  if (upstream.status !== 200) {
    // The API's error envelope is ApiError {code, message, request_id} (issue #418);
    // a pre-contract {"detail": ...} body is still accepted, and anything else falls
    // back to the status-based outcome.
    const body = (await upstream.json().catch(() => null)) as
      | { code?: unknown; detail?: unknown; message?: unknown }
      | null;
    const code =
      asCode(body?.code) ?? asCode(body?.detail) ?? asCode(body?.message) ?? classifyUploadOutcome(upstream.status);
    return failure(upstream.status, code, upstream.headers.get("x-request-id") ?? requestId);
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
