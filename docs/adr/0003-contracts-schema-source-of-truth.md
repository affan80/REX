---
status: accepted
date: 2026-12-03
decision-makers: affan80 (decided by Claude under the owner's standing instruction of 2026-12-03 to complete issues #41 onward and merge them; the owner can reverse this with a superseding ADR)
issue: "#41"
---

# Use JSON Schema as the source of truth for contracts, with generated Python and TypeScript

## Context and Problem Statement

`packages/contracts` is the only place for shared types (hard rule 13). REX needs the same contract in Python (services, workers, SDK) and TypeScript (web app, SDK): the API error body, events on the bus, plugin manifests. We need one source of truth and generated code for the other side, so the two can never drift apart.

## Decision Drivers

* **Hard rule 13:** contracts live in one package and are versioned per package.
* **Two languages, one truth:** neither language's types may be the master copy.
* **Not only HTTP:** events and plugin manifests are not OpenAPI operations.
* **Strict by default:** unknown fields must be rejected, not silently kept (hard rule 1: input from other components is untrusted).
* **Hard rule 14:** every tool is on the licence allowlist and pinned; output is deterministic so CI can check it is up to date.
* **Sole maintainer:** few moving parts, mainstream tools.
* **Latest stable tools**, checked against official docs and registries.

## Considered Options

* **JSON Schema 2020-12 files** as the source; generate Pydantic v2 models and TypeScript types
* **Pydantic models** as the source; export JSON Schema and generate TypeScript from that
* **OpenAPI 3.2** as the source for everything
* **Protocol Buffers** with `buf`

## Decision Outcome

Chosen option: "JSON Schema 2020-12 files as the source, with generated Python and TypeScript". It is language-neutral, covers events and plugin manifests as well as HTTP bodies, and the schema files themselves are the contract that other tools (validators, docs, the OpenAPI document in #86) can reuse. Generated code is committed; `scripts/gen_contracts.py --check` fails CI when it is stale or hand-edited.

### Layout and naming

* Sources: `packages/contracts/schemas/<group>/<name>.schema.json`, for example `events/event-envelope.schema.json`.
* `$id` is `urn:rex:contracts:<group>:<name>:v<major>`; it must match the path. `title` is the class and type name.
* Every top-level schema is a closed object (`additionalProperties: false`) with a description on every property.
* Generated: `src/rex_contracts/<group>/<name>.py` (Pydantic v2, via datamodel-code-generator) and `src/<group>/<name>.ts` (via json-schema-to-typescript), plus generated index files.
* Examples: `packages/contracts/examples/{valid,invalid}/<group>/<name>[.<case>].json`. Contract tests in `tests/contract` check that the schema and the generated Python model accept and reject the same payloads.

### Consequences

* Good, because one set of files defines every contract, and CI proves both languages match it.
* Good, because the Python and TypeScript output is deterministic (no timestamps), so a stale file is a plain diff.
* Good, because the tools are mainstream, MIT-licensed and exactly pinned in the lockfiles.
* Bad, because JSON Schema cannot express every rule (cross-field rules, for example); those live in the consumers and have their own tests.
* Bad, because generated code makes diffs larger; it is excluded from lint, and a hand edit is a CI failure rather than a review comment.
* Neutral, because TypeScript types are compile-time only: runtime validation in TypeScript, if needed, is a later choice (for example Ajv on the same schemas).

### Confirmation

* `tests/contract/test_contracts.py` checks every schema (valid 2020-12, `$id` rule, closed object, documented, examples exist) and that the Python models agree with the schemas on every example.
* `tests/repo/test_gen_contracts.py` runs the real generator and checks determinism, stale and orphan detection.
* `just guards` runs `scripts/gen_contracts.py --check`; `just typecheck` type-checks the generated TypeScript.
* A different source of truth needs a new ADR that supersedes this one.

## Pros and Cons of the Options

### JSON Schema 2020-12 as the source

* Good, because it is a neutral standard that both generators read, and it covers events and plugins.
* Good, because the `$id` and schema files can be published and validated by any language.
* Bad, because the schema is a second format to write next to the code, with no type checker until generation.
* Licence: datamodel-code-generator `MIT`, pydantic `MIT`, json-schema-to-typescript `MIT`, jsonschema `MIT`, typescript `Apache-2.0`. All allowed.
* Security: generated models reject unknown fields and enforce patterns and lengths; tools are pinned with hashes in `uv.lock` and `pnpm-lock.yaml`.
* Versions checked: datamodel-code-generator 0.107.0, pydantic 2.14.4, jsonschema 4.26.0, json-schema-to-typescript 16.0.0, typescript 7.0.2 (registries, 2026-12-03).

### Pydantic models as the source

* Good, because Python developers write ordinary classes with a type checker, and FastAPI already uses them.
* Bad, because Python becomes the master copy; the TypeScript side depends on an export step, and non-HTTP contracts need extra care.
* Bad, because Pydantic's exported schema has Pydantic-specific shape (for example `anyOf` with null), which makes the TypeScript types noisier.
* Licence: `MIT`. Allowed.

### OpenAPI 3.2 as the source for everything

* Good, because OpenAPI 3.2.0 is the current standard for HTTP APIs and many tools consume it.
* Bad, because events and plugin manifests are not HTTP operations, so they would be forced into `components/schemas` without being part of any API. The HTTP API document (#86) will reference these schemas instead.
* Licence: the specification is Apache-2.0 (OpenAPI Initiative).

### Protocol Buffers with buf

* Good, because it has strong, versioned code generation and built-in breaking-change detection.
* Bad, because it adds a toolchain (protoc or buf, plugins) and a binary-first model, while REX's HTTP and event payloads are JSON.
* Licence: Protocol Buffers `BSD-3-Clause`; buf `Apache-2.0`. Allowed, but not chosen.

## More Information

* JSON Schema 2020-12: <https://json-schema.org/draft/2020-12>
* OpenAPI Specification v3.2.0: <https://spec.openapis.org/oas/v3.2>
* CloudEvents v1.0.2 (event envelope design reference): <https://github.com/cloudevents/spec>
* Versioning rules built on this decision: [`docs/architecture/versioning.md`](../architecture/versioning.md)
* Sources and registry versions were checked on 2026-12-03.
* This ADR was decided under the owner's standing instruction to complete and merge issues one after another. It is recorded as the owner's decision, made through Claude. Reverse it with a superseding ADR.
