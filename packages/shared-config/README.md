# shared-config

Typed settings and structured, redacted logging shared by every REX service and worker (issue #42).

## Settings

```python
from pydantic import SecretStr
from rex_shared_config import RexSettings

class ApiSettings(RexSettings):
    port: int = 8000
    database_password: SecretStr          # never prints its value

settings = ApiSettings()                  # reads REX_* variables, then secret files
```

Priority: arguments, then `REX_*` environment variables, then secret files. Secret files live in the directory named by `REX_SECRETS_DIR`, one file per field, named like the field (`database_password`); a trailing newline is stripped. Settings are immutable. When a value is invalid, log `validation_errors(exc)`, not `exc.errors()`: pydantic's `errors()` includes the rejected input, which for a secret field is the secret.

## Logging

```python
from rex_shared_config import configure_logging, get_logger

configure_logging("api", "INFO")          # once, at startup
get_logger(__name__).info("artifact stored", project_id=project_id)
```

One JSON object per line: `timestamp` (UTC), `level`, `service`, `event`, your fields, and `trace_id`/`span_id` when a span is active (OpenTelemetry). Third-party libraries that use the standard `logging` module go through the same pipeline.

## Redaction (hard rule 9)

Values under sensitive keys (`password`, `token`, `api_key`, `Authorization`, `cookie`, `private_key` and variants) are replaced by `[REDACTED]`, and text is scanned for credential shapes (JWTs, `Bearer` credentials, GitHub, AWS, Slack, Google and `sk-` keys, PEM private keys, passwords in URLs, `password=...` pairs). The finished line is scrubbed once more. A value that cannot be inspected becomes `[UNLOGGABLE]`.

**Limit:** redaction cannot know every secret format. Do not log secrets. The regression test is `tests/security/test_logging.py`.
