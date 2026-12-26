# REX frontend capability matrix

Status: verified baseline for the frontend backlog (#323), produced by the audit in #304 on branch `dev`.
Later UI work updates specific sections with pointers rather than rewriting history; authentication,
for example, moved from §5's "no session" state to the implemented flow in
[`auth-flow.md`](auth-flow.md) (#307). Every claim below was checked against the cited source file;
nothing is assumed. The matrix is a snapshot of API v1.2.0 and web app 0.1.0 — re-verify against the
cited files before building on any row.

## 1. Existing frontend baseline

| Fact | Value | Source |
|---|---|---|
| Framework | Next.js 16.5.3 (App Router), React 19.3.1, react-dom 19.3.1 | [`apps/web/package.json`](../../apps/web/package.json) |
| Language / tooling | TypeScript 7.1.2, oxlint 1.98.0 (`--deny-warnings`), Playwright 1.66.1 | [`apps/web/package.json`](../../apps/web/package.json) |
| Screens | One page: static product title + "Sign in" link to `/api/auth/login` | [`apps/web/src/app/page.tsx`](../../apps/web/src/app/page.tsx) |
| Routes | `GET /api/auth/login` redirects to the OIDC issuer's authorization endpoint (`client_id`, `redirect_uri`, `response_type=code`, `scope=openid`) | [`apps/web/src/app/api/auth/login/route.ts`](../../apps/web/src/app/api/auth/login/route.ts) |
| Session handling | None yet: there is no callback route under `src/app/api/auth/`, no cookie/session store, no protected-route check | file tree of [`apps/web/src/app/`](../../apps/web/src/app/) |
| API client in the web app | None: `apps/web` does not import `@rex/typescript-sdk`; no fetch wrapper, no generated types are wired | grep over [`apps/web/`](../../apps/web/package.json) (no `typescript-sdk` reference) |
| Security headers | CSP `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin` | [`apps/web/next.config.mjs`](../../apps/web/next.config.mjs) |
| Workspace | pnpm monorepo (`apps/*`, `packages/*`) with supply-chain settings (`minimumReleaseAge`, `trustPolicy`, `strictDepBuilds`, `engineStrict`) | [`pnpm-workspace.yaml`](../../pnpm-workspace.yaml) |
| Metadata | Title/description only; no theme, no fonts, no global CSS | [`apps/web/src/app/layout.tsx`](../../apps/web/src/app/layout.tsx) |

## 2. SDK and type generation (reuse this; never duplicate types)

The TypeScript SDK [`packages/typescript-sdk`](../../packages/typescript-sdk/README.md) is **generated** from
[`docs/api/openapi.json`](../api/openapi.json) by `scripts/gen_ts_sdk.py` (recipe `just sdk`; guard
`gen_ts_sdk.py --check` runs in `just guards` and fails when stale). `src/generated/api.ts` holds one method per
operation plus request/response types; [`src/client.ts`](../../packages/typescript-sdk/src/client.ts) is a
hand-written fetch client (`RexClient`, `RexApiError`, `paginate()`). Its major equals the API major. The web app
must consume this package for all API calls instead of declaring its own types (workflow rule 6 in #323).
Regenerate with `just sdk` whenever the API document changes; never edit `src/generated/api.ts`.

The API document itself is generated from the typed FastAPI handlers (ADR-0004): `just openapi` rewrites it and
`just guards` fails if it is stale ([`docs/api/README.md`](../api/README.md)).

## 3. Verified API capability table (API v1.2.0)

Contract: [`docs/api/openapi.json`](../api/openapi.json) (`info.version = 1.2.0`, generated from
[`services/api/src/rex_api/app.py`](../../services/api/src/rex_api/app.py) `API_VERSION`).

| Capability | Route | Status | Verified behaviour and notes |
|---|---|---|---|
| Liveness | `GET /healthz` | Served, **not in OpenAPI** | Service-kit app factory adds it with `include_in_schema=False` — an infrastructure endpoint, not a published contract ([`packages/service-kit/src/rex_service_kit/app.py`](../../packages/service-kit/src/rex_service_kit/app.py)) |
| Readiness | `GET /readyz` | Served, **not in OpenAPI** | Same as above; checks include `database` (engine connect + `SELECT 1`, plus the unprivileged-role guard from #247) ([`app.py`](../../services/api/src/rex_api/app.py), [`rex_service_kit/app.py`](../../packages/service-kit/src/rex_service_kit/app.py)) |
| Notes: create | `POST /v1/projects/{project_id}/notes` | **In OpenAPI** | 201; body `{body: string}` 1–2000 chars, closed schema (`extra="forbid"`); write commits before the response ([`services/api/src/rex_api/notes.py`](../../services/api/src/rex_api/notes.py)) |
| Notes: list | `GET /v1/projects/{project_id}/notes` | **In OpenAPI** | Keyset pagination, oldest first; `limit` 1–100 (default 50), opaque `cursor` ≤ 512 chars; returns `{items, next_cursor}`; bad cursor → `400 invalid_cursor` ([`notes.py`](../../services/api/src/rex_api/notes.py), [API conventions](../api/README.md)) |
| Notes: read one | `GET /v1/projects/{project_id}/notes/{note_id}` | **In OpenAPI** | 200 or `404 not_found` ([`notes.py`](../../services/api/src/rex_api/notes.py)) |
| Artifact upload | `POST /v1/projects/{project_id}/artifacts` | **In OpenAPI** | `application/octet-stream` body, streamed; identity headers `x-rex-artifact-id` (required in practice; query fallback `?artifact_id=`) and `x-rex-filename` (default `artifact`); 2 GiB cap on the stream; SHA-256 computed on the stream; 3600 s route window; per-project budget of 4 concurrent uploads; success 201 `{artifact_id, project_id, sha256, size, storage_key}` ([`services/api/src/rex_api/artifacts.py`](../../services/api/src/rex_api/artifacts.py), [`MAX_UPLOAD_BYTES`](../../packages/service-kit/src/rex_service_kit/ingestion.py)) |
| Evidence list | `GET /v1/projects/{project_id}/evidence` | **In OpenAPI** | **Plain array, not paginated** (exception to the pagination convention), oldest last; fields `evidence_id, project_id, permit_jti, artifact_sha256, tool_name, result_hash, signed_at, signature (hex), signer_kid`; the signature is Ed25519 over the canonical JSON of the record without `signature` ([`artifacts.py`](../../services/api/src/rex_api/artifacts.py), `verify_evidence_signature`) |

Error contract (documented on every operation): every non-2xx is
[`ApiError`](../../packages/contracts/schemas/common/api-error.schema.json) `{code, message, request_id}`;
`403` deny-by-default, `413` on bodies, `422` where validated, `500`/`504` always possible. Send `X-Request-ID`
(UUID) or the server makes one and returns it ([`docs/api/README.md`](../api/README.md)).

### 3.1 Implementation-vs-contract gaps found by this audit (do not build against them)

1. **Undocumented artifact-upload statuses.** The handler can return `400` (missing `x-rex-artifact-id`, body
   longer than declared `content-length`), `401` (`unauthorized` from the token authorizer), `409`
   (`ArtifactConflictError`, #251), `429` (`upload_budget_exceeded`, #273) and `502` (`storage_unavailable`,
   #274) — none of these appear in [`docs/api/openapi.json`](../api/openapi.json) for the artifacts route,
   which documents only `201/403/413/422/500/504` ([`artifacts.py`](../../services/api/src/rex_api/artifacts.py)
   vs the contract).
2. **Non-canonical error bodies on those paths.** The `400/409/429` responses are plain `JSONResponse`s with a
   `{"detail": ...}` body, not the `ApiError` envelope ([`artifacts.py`](../../services/api/src/rex_api/artifacts.py)).
   A UI cannot rely on `code`/`request_id` for exactly those statuses.
3. **No auth scheme in the contract.** `securitySchemes` is empty and no operation declares `security`; the
   `401` responses exist only at runtime ([`openapi.json`](../api/openapi.json),
   [`authorization.py`](../../services/api/src/rex_api/authorization.py)).
4. **Undocumented notes-create 409 — found while implementing #309, RESOLVED in API v1.5.0 (#418).** The notes
   create path could return `409 project_archived` (the archived guard #345 added to
   [`notes.py`](../../services/api/src/rex_api/notes.py)) while the contract declared only
   `201/403/413/422/500/504`. v1.5.0 declares the `409` as an `ApiError` body, and
   `services/api/tests/test_notes.py::test_the_notes_contract_declares_every_status_the_routes_can_return`
   pins the rule: every status a handler can produce must be declared on the operation.

These were backend contract defects; items 1-2 were resolved in API v1.5.0 (issue #418): the upload refusals
speak the canonical `ApiError` envelope and every status the notes and artifacts operations can produce is
declared (`400/409/429/502` on artifacts POST, `409` on notes POST). Item 3 (no auth scheme) stays open by
design until the OIDC identity work (#341/#342) defines it.

## 4. Missing API contracts (marked unavailable, not assumed)

No public UI-facing API exists today for any of the following; a UI screen that needs them is blocked until the
backend contract lands (searched: `services/api/src/rex_api/` routes and
[`openapi.json`](../api/openapi.json) paths):

| Capability | Status |
|---|---|
| Project CRUD / project list for the signed-in user | **Shipped after this audit** (#415, #416): `GET/POST /v1/projects`, read/update/archive, memberships with policy-backed roles — the directory screen consumes the list (§9.4) |
| Artifact list / detail / download / delete | **No route** (only the upload 201 receipt) |
| Job lifecycle (submit, status, queue depth) | **No route** (jobs flow over NATS; the scheduler publishes, workers consume) |
| Findings (list, detail, review workflow) | **No route** |
| Intelligence graph (relationships, provenance) | **No route** |
| AI Council (sessions, context, orchestration) | **No route** |
| Reports (generation, export) | **No route** |
| Signature verification endpoint | **No route** (verification is a client-side capability: `verify_evidence_signature` shows the canonical payload to sign; a UI may verify only with a trusted, separately distributed public key) |
| Whoami / session / profile | **No route** (identity #3 / ADR-0013 decides the provider; the API has no session introspection) |

## 5. Authentication / session findings

> **Update (#307):** the browser flow described here is now implemented — Authorization Code + PKCE,
> state/nonce binding, JWE session cookie, server-side workspace protection and sign-out. See
> [`auth-flow.md`](auth-flow.md) for the authoritative description; what follows is the
> pre-implementation baseline. The API-side findings below remain true.

- **Browser side:** only the redirect exists. `/api/auth/login` builds the Keycloak authorization URL from
  `REX_OIDC_ISSUER`, `REX_OIDC_CLIENT_ID`, `REX_OIDC_REDIRECT_URI` (defaults for local dev) and redirects
  ([`apps/web/src/app/api/auth/login/route.ts`](../../apps/web/src/app/api/auth/login/route.ts)). There is no
  callback handler, no code exchange, no token storage, no logout, no middleware guarding pages.
- **API side:** authorization is the `ProjectAuthorizer` protocol — `DenyAll` by default, `DevTokenAuthorizer`
  as the dev stand-in (bearer tokens bound to project UUIDs via `REX_DEV_TOKEN_BINDINGS`; `401 unauthorized` /
  `403 forbidden`) ([`services/api/src/rex_api/authorization.py`](../../services/api/src/rex_api/authorization.py)).
  Production does not set the binding and denies everything until the policy engine (#7 / ADR-0009) and OIDC
  identity land.
- **Consequence for the UI:** there is **no authenticated path from browser session to API bearer token** in the
  code today. Until #307 lands that bridge, any UI feature that calls the API can only be exercised against a
  dev-token deployment, and "private workspace" screens must not ship (release gate in #323).
- The E2E harness already pins the redirect shape (`client_id=rex-web`, `response_type=code`, `scope=openid`)
  without a real Keycloak ([`apps/web/e2e/web.spec.ts`](../../apps/web/e2e/web.spec.ts)).

## 6. Existing test / quality commands

| Check | Command | Runs where |
|---|---|---|
| Web lint | `pnpm --filter @rex/web lint` (oxlint, deny warnings) | local + CI |
| Web typecheck | `pnpm --filter @rex/web typecheck` | local + CI (`just typecheck-ts` runs all TS packages) |
| Web unit tests | `pnpm --filter @rex/web test` (`node --test` over `test/*.test.ts`) | local + CI |
| Web production build | `pnpm --filter @rex/web build` | local + CI |
| Web browser E2E | `pnpm --filter @rex/web exec playwright test`; CI job `web-e2e` builds the app, serves `next start` on `127.0.0.1:3100`, sets `REX_WEB_E2E_BASE_URL`, `REX_OIDC_ISSUER=http://127.0.0.1:3100/oidc-fake`, `REX_OIDC_REDIRECT_URI` | local + CI ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), [`playwright.config.ts`](../../apps/web/playwright.config.ts)) |
| SDK regeneration guard | `just guards` (includes `gen_ts_sdk.py --check`, OpenAPI freshness, breaking-change check) | local + CI |
| Repo docs guard | `uv run --no-project --with markdown-it-py==4.3.0 python scripts/check_docs.py` (relative links must point at tracked files) | local + CI |

CI gate for UI pull requests: the `web-e2e` job triggers when `typescript` paths change; PR titles must be
Conventional Commits; the repository guards run on every PR.

## 7. Frontend implementation constraints (from the threat model and #323 release gates)

1. **Artifact content is hostile (A1):** no artifact-derived string may execute or render as active HTML. The
   CSP already forbids third-party and inline scripts ([`next.config.mjs`](../../apps/web/next.config.mjs));
   keep it that way — no `dangerouslySetInnerHTML` on artifact/evidence-derived text.
2. **Signature presence is not verification:** listing a signature does not prove the record. A UI may label a
   record "signed" from the data and "verified" only after actually verifying against a trusted public key
   (rule 11; [`artifacts.py`](../../services/api/src/rex_api/artifacts.py) `verify_evidence_signature` defines
   the canonical payload). There is no server-side verification endpoint (§4).
3. **AI output is advisory, never proof:** no AI-derived value may be presented as verified evidence or a
   finding without a linked evidence record (rule 8, B5-1).
4. **Deny by default, per-project isolation:** every request is scoped to one `project_id`; the UI has no
   cross-project view and must treat `403` as a first-class state, not an error page (rule 3, B1-1).
5. **No secrets in the client:** tokens come from the environment/server side only; never read credentials into
   browser code or logs (rule 9, B1-4).
6. **Uploads are capped at 2 GB and streamed:** the browser should stream the body (`Blob`/streaming fetch) and
   must set the identity headers the contract declares; a UI that buffers files fully in memory would break the
   bounded-memory design (#273) (rule 4).
7. **Tool output is untrusted data:** filenames, note bodies and evidence strings are quoted data in the UI —
   they never drive behaviour (rule 1).
8. **Every screen ships loading, empty, error and permission states** (#323 release gates); the API's error
   contract (§3) is the mapping source once the gaps in §3.1 are fixed.
9. **Dependencies:** pnpm supply-chain settings apply to anything the UI adds (`minimumReleaseAge` 1440 min,
   licence check per rule 14) ([`pnpm-workspace.yaml`](../../pnpm-workspace.yaml)).

## 8. Overview screen: real health/readiness consumption (#308)

Implemented in [`apps/web/src/lib/api-health.ts`](../../apps/web/src/lib/api-health.ts),
[`apps/web/src/app/api/health/route.ts`](../../apps/web/src/app/api/health/route.ts) and
[`apps/web/src/components/health/service-health.tsx`](../../apps/web/src/components/health/service-health.tsx).

1. **Routes consumed:** `GET /healthz` and `GET /readyz` only (§3 rows above). Both are verified in
   service-kit, and both are **absent from OpenAPI v1.2.0**, so the generated SDK has no methods for
   them — this is the reported contract-vs-implementation mismatch required by issue #308.
2. **Why a server-side observer:** the API declares no CORS, and the web CSP is `connect-src 'self'`
   ([`apps/web/src/middleware.ts`](../../apps/web/src/middleware.ts)), so the browser cannot call the
   API directly. The same-origin route handler `GET /api/health` observes both endpoints server-side
   (3 s timeout, `redirect: "error"`, `no-store`) and returns only classified states — never bodies,
   request ids or error text.
3. **States:** `ready` (exact documented bodies `{"status":"ok"}` / `{"status":"ready"}`),
   `not-ready` (503 with flat `ApiError` `code:"not_ready"`), `unreachable` (transport failure with a
   bounded reason), `unknown` (any other answer, including malformed bodies — never upgraded to a
   claim), `unconfigured` (no `REX_API_BASE_URL` on the deployment).
4. **Honesty rules kept:** no activity section (no activity API exists), capability cards for
   projects/artifacts/evidence/findings/workers/AI gateway/project metrics render the shared planned
   state with the specific missing capability named; observation timestamps are recorded by the
   observing process because the API returns none.

## 9. Artifact intake screen (#310)

Implemented in [`apps/web/src/lib/artifact-upload.ts`](../../apps/web/src/lib/artifact-upload.ts),
[`apps/web/src/app/api/projects/[projectId]/artifacts/route.ts`](../../apps/web/src/app/api/projects/[projectId]/artifacts/route.ts),
[`apps/web/src/components/artifacts/upload-panel.tsx`](../../apps/web/src/components/artifacts/upload-panel.tsx)
and [`apps/web/src/app/(workspace)/projects/[projectId]/upload/page.tsx`](../../apps/web/src/app/(workspace)/projects/[projectId]/upload/page.tsx).

1. **Route consumed:** `POST /v1/projects/{project_id}/artifacts` (§3 row), byte-for-byte per the
   verified implementation: streamed `application/octet-stream`, required `x-rex-artifact-id`
   (400 without it), `x-rex-filename` sanitized for header safety, 429 budget, 413 over 2 GiB
   (`MAX_UPLOAD_BYTES`), 409 duplicate ID, 401/403 from the authorizer, 201
   `{artifact_id, project_id, sha256, size, storage_key}`.
2. **SDK adapter rationale (per the issue's handoff):** the generated client JSON-encodes every
   body ([`packages/typescript-sdk/src/client.ts`](../../packages/typescript-sdk/src/client.ts)),
   so it cannot express the streamed octet-stream contract. The smallest adapter is the same-origin
   relay handler above, which streams `request.body` straight through (`duplex: "half"`, no
   buffering, no shorter timeout than the API's own 3600 s window). No mock upload endpoint exists.
3. **Credentials:** `REX_API_BASE_URL` and `REX_API_UPLOAD_TOKEN` are read server-side only; the
   browser holds neither. Until the backend identity work lands (#341/#342), deployments without a
   configured credential will see the API's own 401/403 rendered as first-class states — that is the
   platform's real authorization posture, not a frontend simulation.
4. **Project identity:** the screen is scoped by the URL (`/projects/{projectId}/upload`); the value
   is an untrusted locator and every authorization decision stays with the API. No project selector,
   no fabricated records (#309 documents the missing project-identity contract).
5. **Result hygiene:** the relay strips `storage_key` from the API's 201 before the browser sees the
   response (structural test enforces it) and forwards the safe correlation id; the result is
   labelled "Stored successfully — has not been analysed"; no preview/execution surface exists
   (structural test: no object URLs, no img/iframe/embed/object/svg, no dynamic href, no download
   affordance); progress is indeterminate because the transport cannot measure wire progress.
6. **Middleware:** `/projects/*` joined the middleware's presence-check list so deep links survive
   the login flow (returnTo was already validated same-origin); the (workspace) layout remains the
   authoritative session check.

### 9.1 Upload receipt (#311)

[`apps/web/src/components/artifacts/upload-receipt.tsx`](../../apps/web/src/components/artifacts/upload-receipt.tsx)
renders the authoritative metadata from the upload response only: server-confirmed rows (artifact ID,
project ID, SHA-256, size, correlation ID — monospace with copy controls) and client-supplied rows
(filename, reported type) visually separated and labelled "client-supplied … not confirmed by the
API". Missing fields render an explicit "Not returned by the API" placeholder instead of a fabricated
value; the persistence limitation is stated in the receipt ("only from the upload response; no
artifact read endpoint — refreshing loses it"); the stored bytes are labelled untrusted; the storage
key is structurally unreachable from the receipt (`test/upload-safety.test.ts`). No GET artifact
endpoint was invented and none exists in OpenAPI v1.2.0.

### 9.2 Evidence explorer (#312)

[`apps/web/src/components/evidence/evidence-explorer.tsx`](../../apps/web/src/components/evidence/evidence-explorer.tsx),
[`apps/web/src/lib/evidence.ts`](../../apps/web/src/lib/evidence.ts) and the GET relay
[`apps/web/src/app/api/projects/[projectId]/evidence/route.ts`](../../apps/web/src/app/api/projects/[projectId]/evidence/route.ts)
consume `GET /v1/projects/{project_id}/evidence` (§3 row): plain array, no pagination, server
ordering `signed_at, evidence_id` (oldest last) preserved with no client-side sort. All nine
contract fields are displayed (list: ID/tool/artifact hash/result hash/signed timestamp; inspector:
all of them via the #313 integrity panel). Signature presence renders through #313's
`SignatureStatus {state: "present"}` plus "Verification unavailable" — no verifier exists (§4), so
no verified badge can render (structural test forbids it). The explorer is read-only (structural
test forbids mutation verbs); relay credentials use `REX_API_TOKEN` (the general relay credential;
`REX_API_UPLOAD_TOKEN` from #310 remains accepted).

### 9.3 Project-scoped research notes (#309)

[`apps/web/src/lib/notes.ts`](../../apps/web/src/lib/notes.ts),
[`apps/web/src/app/api/projects/[projectId]/notes/route.ts`](../../apps/web/src/app/api/projects/%5BprojectId%5D/notes/route.ts),
[`apps/web/src/components/notes/notes-panel.tsx`](../../apps/web/src/components/notes/notes-panel.tsx)
and [`apps/web/src/app/(workspace)/projects/[projectId]/notes/page.tsx`](../../apps/web/src/app/(workspace)/projects/%5BprojectId%5D/notes/page.tsx)
consume the two notes operations (§3 rows): `GET /v1/projects/{project_id}/notes` (keyset pages,
oldest first — server order preserved, no client-side sort/filter; `next_cursor` chaining only,
never fabricated) and `POST /v1/projects/{project_id}/notes` (`NoteIn` 1–2000 chars validated in
the browser against the contract's bounds before anything is sent). The issue's blocker resolved
when #345/#415 added the authoritative project directory (`GET /v1/projects`) and #343/#416 the
policy-backed membership roles; per-project screens stay URL-addressable (the issue's out-of-scope
list excludes a projects directory screen, which is tracked separately). The relay keeps the
credential server-side (`REX_API_TOKEN`, `REX_API_UPLOAD_TOKEN` accepted), gates the URL project id
by UUID shape, forwards `limit` (1–100) and `cursor` (≤ 512) only when well-formed, and reduces
every upstream error to `{status, code, request_id}`. States: loading, empty (composer stays
available), 401/403/422/network/server through #315, plus two composer-specific honest states —
an invalid body is refused without a network call, and `409 project_archived` renders as "archived
and read-only" (the note the API added in #345 that the published contract does not yet declare —
see §3.1). Note text renders as text only: no HTML injection surface exists (structural guard) and
a hostile note body renders inert in the browser (E2E).

### 9.4 Projects directory (#419)

[`apps/web/src/lib/projects.ts`](../../apps/web/src/lib/projects.ts),
[`apps/web/src/app/api/projects/route.ts`](../../apps/web/src/app/api/projects/route.ts),
[`apps/web/src/components/projects/projects-directory.tsx`](../../apps/web/src/components/projects/projects-directory.tsx)
and [`apps/web/src/app/(workspace)/projects/page.tsx`](../../apps/web/src/app/(workspace)/projects/page.tsx)
consume `GET /v1/projects` (the authoritative caller-scoped directory shipped in #415, API v1.5.0):
keyset pages, oldest first (`created_at, id` — server order preserved, no client-side sort or filter),
`next_cursor` chaining only, never fabricated. The relay keeps the credential server-side (`REX_API_TOKEN`,
`REX_API_UPLOAD_TOKEN` accepted), forwards `limit` (1–100) and `cursor` (≤ 512) only when well-formed, and
reduces every upstream error to `{status, code, request_id}`. States: loading, empty, 401/403/422/network/
server through #315, plus the dev-wildcard `400 wildcard_not_enumerable` as its own classified state — the
dev wildcard identity may open any project but cannot enumerate the directory, so a generic "invalid request"
copy would be dishonest. Each listed project links to its existing per-project screens
(`/projects/{id}/upload|evidence|notes`) and renders name/description/state exactly as returned; archived
projects (state `archived`) render read-only. The sidebar Projects item is live (the #306 shell guard pins
the route to disk) and the middleware's extra `/projects` prefix was retired — the registry's prefix rule now
covers every `/projects/*` path. Project create/edit/archive UI and membership management remain out of scope
until their UX intent is settled.
