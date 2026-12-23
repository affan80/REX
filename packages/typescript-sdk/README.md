# @rex/typescript-sdk

TypeScript client for the REX API v1. Types and one method per operation are **generated** from
[`docs/api/openapi.json`](../../docs/api/openapi.json) into `src/generated/api.ts` by `scripts/gen_ts_sdk.py`
(`just sdk`); never edit that file. `just guards` fails if it is stale. The fetch client in `src/client.ts` is
hand-written.

```ts
import { paginate, RexApiError, RexClient } from "@rex/typescript-sdk";

const client = new RexClient({
  baseUrl: "https://rex.example.com",
  authenticate: () => ({ authorization: `Bearer ${process.env.REX_TOKEN}` }), // from the environment, never in code
});

const note = await client.notesCreate({ project_id }, { body: "hello" }, { idempotencyKey: crypto.randomUUID() });
for await (const n of paginate((cursor) => client.notesList({ project_id }, { cursor, limit: 100 }))) {
  console.log(n.body);
}
```

Runnable example: [`examples/list-notes.ts`](examples/list-notes.ts) (`node examples/list-notes.ts <project-id>`).

## Behaviour

| | |
|---|---|
| Errors | Every failure is a `RexApiError` with `status`, `code`, `message` and `requestId`. Server errors carry the API's `ApiError` code; a body that is not the error contract is never echoed (`http_error`). Client-side codes: `timeout`, `network_error`, `redirect_refused`. |
| Safety | `https` only (plain `http` for localhost, or with `allowInsecureHttp`); no credentials in `baseUrl`; redirects are refused so authentication headers never reach another host; path parameters are URL-encoded. |
| Limits | 30 s per request by default (`timeoutMs`); pass an `AbortSignal` in the options to cancel. |
| Tracing | Each request sends `X-Request-ID` (a fresh UUID unless you pass `requestId`); errors report the server's id. |
| Retries | None automatic. Pass `idempotencyKey` on creates so a retry you make is safe. |
| Pagination | `paginate()` walks `{items, next_cursor}` pages and refuses a cursor that does not advance. |

Identity is not decided yet (#3), so `authenticate` returns whatever headers the deployment needs.

## Versions

The SDK follows SemVer and **its major equals the API major** it targets (SDK `1.x` talks to `/v1`,
[versioning](../../docs/architecture/versioning.md)). `API_VERSION` is the exact API document it was generated from,
and both versions go in the `User-Agent` (`rex-typescript-sdk/1.0.0 (api 1.0.1)`; browsers may drop that header).
A test keeps `SDK_VERSION`, `package.json` and the API major in step. When the API gains operations, regenerate and
raise the SDK minor; when the API major changes, the SDK major changes with it.

## Develop

```bash
just sdk                                   # regenerate src/generated/api.ts after the API document changes
pnpm --filter @rex/typescript-sdk test     # node:test against a real local HTTP server
pnpm --filter @rex/typescript-sdk typecheck
```

The package ships TypeScript source (`exports` points at `src/index.ts`) for use inside this workspace; a built
JavaScript bundle and publishing to a registry come when there is an outside consumer. Lint arrives with the
TypeScript quality gate (#20).
