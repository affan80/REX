# Changelog

All notable changes to this package are recorded here, in the [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) format. The package follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html); see the [versioning scheme](../../docs/architecture/versioning.md).

## [0.1.0] - 2026-12-03

### Added
- `ApiError` (`urn:rex:contracts:common:api-error:v1`): error body returned by every REX API.
- `EventEnvelope` (`urn:rex:contracts:events:event-envelope:v1`): wrapper around every event, scoped to one project.
- Generated Pydantic v2 models (`rex_contracts`) and TypeScript types (`@rex/contracts`).
