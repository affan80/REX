# Changelog

All notable changes to this package are recorded here ([Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)).

## [0.1.0] - 2026-12-03

### Added
- `RexSettings`: typed settings from `REX_*` environment variables and secret files; secrets are `SecretStr`; `validation_errors()` for safe error reporting.
- `configure_logging()` and `get_logger()`: structured JSON logs with OpenTelemetry trace ids; standard-library logging goes through the same pipeline.
- Secret redaction by key and by shape, with a last-resort scrub of the rendered line.
