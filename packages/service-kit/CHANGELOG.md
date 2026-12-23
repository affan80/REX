# Changelog

## 0.1.0

- App factory, `ApiError` handlers, request id, body and time limits, health and readiness, graceful shutdown.
- Project-scoped database transactions for row-level security.
- Keyset pagination helpers and the `Idempotency-Key` interface.

## 0.2.0

- `error_responses` and `install_openapi`: the OpenAPI document describes every error as `ApiError`; 403, 500 and 504 on every operation, 413 on operations with a body.
- `LimitQuery` and `CursorQuery`: one definition of the list parameters.
