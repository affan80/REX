# REX public API

[`openapi.json`](openapi.json) is the contract of **API v1**, generated from the typed handlers of
[`services/api`](../../services/api/README.md) (ADR-0004). Never edit it by hand: `just openapi` rewrites it, and
`just guards` (CI job "Repository guards") fails if it is stale. The document is OpenAPI 3.1, as emitted by FastAPI.

## Conventions

| Topic | Rule |
|---|---|
| Version | The path carries the major (`/v1/...`). `info.version` is the API's SemVer (`API_VERSION` in `services/api/src/rex_api/app.py`), not the package version. See [versioning](../architecture/versioning.md). |
| Errors | Every non-2xx response is the contracts [`ApiError`](../../packages/contracts/schemas/common/api-error.schema.json): `code` (stable, machine-readable), `message`, and the `request_id` to quote when asking for help. The kit rewrites FastAPI's default error schemas, so the document and the service agree. Bodies never echo input, stack traces or paths. |
| Always possible | `403` (deny by default), `500` and `504` (request time limit) are documented on every operation; `413` where a body limit applies (default 1 MiB per operation; the artifact upload route allows 2 GiB and streams to disk); `422` where input is validated. |
| Request id | Send `X-Request-ID` (a UUID) or the server makes one; it is returned in the `X-Request-ID` header and in error bodies. |
| Pagination | Keyset. A list takes `limit` (1 to 100, default 50) and `cursor` (opaque, at most 512 characters) and returns `{"items": [...], "next_cursor": "..." or null}`. Pass `next_cursor` back as `cursor`; `null` means the last page. Cursors are not stable across API majors and must not be built by clients. A bad cursor is `400 invalid_cursor`. |
| Unknown fields | Requests are closed: unknown fields are rejected with `422`. Clients must ignore unknown fields in responses. |
| Projects | Every resource lives under `/v1/projects/{project_id}/...`; a project cannot see another project's data (row-level security). |

## Clients

The TypeScript SDK ([`packages/typescript-sdk`](../../packages/typescript-sdk/README.md)) is generated from this document (`just sdk`); its major version equals the API major. The Python SDK ([`packages/python-sdk`](../../packages/python-sdk/README.md)) targets the same API major and uses the generated `rex-contracts` models for error responses.

## Breaking changes

`scripts/check_api_breaking.py` (in `just guards`) compares `openapi.json` with the copy on the base branch.

- **Breaking** (needs a new API major, `info.version` `2.0.0`, served beside `/v1` as `/v2`): removing a path, operation,
  parameter, request or response field or a success response; a new required parameter or request field; a stricter type,
  format, enum, length or range in a request; a changed type or format, a field no longer always present, or a new
  enum value in a response.
- **Additive** (needs a higher minor): new paths, operations, optional parameters or request fields, new response
  fields and statuses.
- Descriptions, summaries, titles and examples change freely; the version does not have to move.
- A deprecated operation stays until its window ends (6 months after the next major, see versioning).

If the baseline cannot be read, the check fails; it never passes silently.
