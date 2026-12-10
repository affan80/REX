# rex-python-sdk

Synchronous Python client for the REX API v1. Its major version follows the API major (1.x targets `/v1`); the
exact API document version is included in the User-Agent.

```python
import os

from rex_sdk import RexClient, iter_notes

client = RexClient(
    os.environ["REX_API_URL"],
    authenticate=lambda: {"Authorization": f"Bearer {os.environ['REX_TOKEN']}"},
)
for note in iter_notes(client, project_id):
    print(note.body)
```

The runnable example is [`examples/list_notes.py`](examples/list_notes.py). Credentials are read from the environment,
never embedded in source. Identity is intentionally caller-supplied until the REX identity decision (#3) is accepted.

## Safety and behaviour

- HTTPS is required. Plain HTTP is accepted only for loopback by default.
- Redirects are refused so authentication headers are never forwarded to another host.
- Request timeout defaults to 30 seconds. No automatic retries are performed.
- Every request carries an `X-Request-ID`; creates may include an `Idempotency-Key`.
- API errors are validated with the generated `rex-contracts` `ApiError` model. Invalid or proxy-generated error bodies are not echoed.
- Path parameters are URL-encoded. Cursor pagination rejects a cursor that does not advance.
- This SDK sends API requests only; artifact parsing and execution remain in isolated workers, never in the API or SDK.

## API surface

The client currently exposes the operations described by the checked-in OpenAPI v1 contract: `notes_list`, `notes_create`, and
`notes_read`. Response records are immutable typed dataclasses.

## Versioning

SDK version: `1.0.0`. API document version: `1.0.1`. The SDK major must equal the API major. The API document is
[`docs/api/openapi.json`](../../docs/api/openapi.json); regenerate the contract metadata after API changes.

## Development

```bash
uv run pytest packages/python-sdk/tests
uv run ruff check packages/python-sdk
uv run mypy packages/python-sdk/src
```
