// GET /api/health — same-origin observation of the API's infrastructure
// health endpoints (issue #308).
//
// The browser cannot reach the API directly (no CORS on the API, and the web
// CSP is `connect-src 'self'`), and /healthz + /readyz are not in the OpenAPI
// contract, so the generated SDK cannot express them. This handler observes
// both routes server-side and returns only classified states — never response
// bodies, request ids or error text — so the overview can show real statuses
// without leaking anything or fabricating data.
//
// The response is deliberately never cached: a health panel that serves a
// stale "ready" is worse than no panel.

import { observeApiServices } from "@/lib/api-health";

export const dynamic = "force-dynamic";

export async function GET(): Promise<Response> {
  const observation = await observeApiServices();
  return Response.json(observation, {
    headers: { "cache-control": "no-store" },
  });
}
