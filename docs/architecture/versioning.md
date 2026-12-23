# Versioning scheme

How REX versions its API, events, plugins and SDKs. It implements hard rule 13 (packages and contracts are versioned per package) and builds on [ADR-0003](../adr/0003-contracts-schema-source-of-truth.md): JSON Schemas in `packages/contracts` are the source of truth.

Everything uses [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html): `MAJOR.MINOR.PATCH`. The release windows below are **defaults** chosen for a single-maintainer project; the owner may change them.

## Principles

1. **Every package has its own version.** A service, worker, SDK or contracts package changes version when it changes, not when something else does.
2. **A contract change is a version change.** If a payload that was valid becomes invalid, or the reverse, the contract's version moves (see "What counts as breaking").
3. **Breaking changes get a new name, not a new meaning.** A breaking change adds a new major (`/v2`, `.v2`) next to the old one; the old one is deprecated, supported for a window, then removed.
4. **Strict in, tolerant out.** Requests and event envelopes are closed schemas: unknown fields are rejected. Event `data` payloads are read tolerantly by consumers within a major version (they ignore fields they do not know).
5. **Readers first.** An additive change to a closed schema (a new optional field) is deployed to consumers and servers before producers and clients start sending it.

## What counts as breaking

For a schema in `packages/contracts`:

| Change | Level | Contracts package version |
|---|---|---|
| Fix a description, add an example, fix a typo | none | patch |
| Loosen a constraint, add an optional field, add a new schema | additive | minor |
| Remove or rename a field, add a **required** field, tighten a constraint, change a type or format, change an enum so that a valid value becomes invalid | **breaking** | major |

The `contracts` package version is the highest level of any change in a release. A breaking change to one schema creates a new schema (see "Naming a new major") and bumps the package major.

### Naming a new major

* Schema files: the old file stays; the new one is added as `schemas/<group>/<name>-v2.schema.json` with `$id` `urn:rex:contracts:<group>:<name>-v2:v2` and `title` `<Name>V2`.
* The old schema gets `"deprecated": true` and its description names the replacement. It is removed in the next package major after its support window.
* Examples and contract tests exist for both until the old one is removed.

## The four surfaces

### HTTP API

* **Major version in the path:** `/v1/...`. The OpenAPI document (#86) describes one major version.
* **Within a major version:** only additive changes (new endpoints, new optional request fields, new response fields). Clients must ignore unknown response fields.
* **Breaking change:** a new `/v2` served beside `/v1`.
* **Deprecation:** a deprecated endpoint or version is marked in the OpenAPI document and answers with `Deprecation` and `Sunset` headers ([RFC 9745](https://www.rfc-editor.org/rfc/rfc9745) and [RFC 8594](https://www.rfc-editor.org/rfc/rfc8594)). Default window: the previous major is served for at least 6 months after the next major is released.
* **Reference spec:** [OpenAPI 3.2.0](https://spec.openapis.org/oas/v3.2).
* **Enforced in CI:** `docs/api/openapi.json` is generated from the service (`just openapi`) and `scripts/check_api_breaking.py` compares it with the base branch inside `just guards`: a breaking change without a new major, or any contract change without a higher `info.version`, fails. Details: [docs/api](../api/README.md). FastAPI emits OpenAPI 3.1 today; the document moves to 3.2 when the framework does.

### Events

* **Name carries the major:** `rex.<domain>.<event>.vN`, for example `rex.artifact.stored.v1` (enforced by the envelope schema).
* **Envelope:** `urn:rex:contracts:events:event-envelope:v1`. Its fields follow the spirit of [CloudEvents 1.0.2](https://github.com/cloudevents/spec) (`id`, `type`, time, a data payload) plus the mandatory `project_id` (hard rule 10).
* **Within a major version:** only additive changes to `data`. Consumers ignore unknown fields.
* **Breaking change:** a new event name `.v2`. Producers publish both versions during the deprecation window (default: 6 months), so consumers can migrate one at a time. Consumers use `id` to ignore duplicates.

### Plugins

* A plugin manifest declares the **plugin API major** it targets (`plugin_api`, a whole number) and, optionally, a minimum minor.
* The host supports the **current and the previous plugin API major**. A plugin built for an older major is refused with a clear error.
* `rex-plugin-sdk` is versioned with the plugin API: SDK `N.x.y` targets plugin API `N`.

### SDKs and CLI

* `rex-python-sdk`, `@rex/typescript-sdk` and the CLI follow SemVer. **The SDK major equals the HTTP API major it targets** (SDK `1.x` talks to `/v1`).
* A new SDK minor adds support for new endpoints or fields. A new SDK major drops an API major that has passed its window.
* Each SDK documents the API majors it supports and sends its version in a `User-Agent` header, so the server can warn about deprecated usage.

## Releases and changelog

* Each package keeps a `CHANGELOG.md` in [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) format. Breaking and deprecated changes are listed under their own headings.
* The version is changed in the pull request that changes the contract, in the same commit as the changelog entry. Pull requests follow Conventional Commits (`feat`, `fix`, and `!` or a `BREAKING CHANGE:` footer for breaking changes).
* Releases are cut from `dev` into `main` by the owner (CONTRIBUTING §6).

## How this is enforced

| Rule | Enforced by |
|---|---|
| Schema is valid 2020-12, `$id` matches the path, closed object, documented | `tests/contract/test_contracts.py` |
| Generated Python and TypeScript match the schemas | `scripts/gen_contracts.py --check` in `just guards` |
| Valid and invalid examples behave as documented | `tests/contract/test_contracts.py` |
| Breaking changes need a major bump and a deprecation entry | Planned: contract CI in #28 (compares a pull request's schemas with `dev`) |
| API, SDK and plugin version policy | Planned with the API (#86), SDKs and plugin SDK; until then this page is the rule |
