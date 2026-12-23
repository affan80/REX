# contracts

The only place for types shared between REX services, workers, SDKs and the web app (hard rule 13).

**JSON Schemas are the source of truth.** Python (Pydantic v2) and TypeScript types are generated from them and committed; never edit generated files by hand.

```
schemas/<group>/<name>.schema.json   source of truth (JSON Schema 2020-12)
examples/{valid,invalid}/<group>/    payloads the contract tests check
src/rex_contracts/                   generated Python package (import rex_contracts)
src/                                 generated TypeScript types (@rex/contracts)
```

## Working with contracts

| Task | Command |
|---|---|
| Regenerate Python and TypeScript after changing a schema | `just contracts` |
| Check that generated files are up to date | `just contracts-check` (also part of `just guards`) |
| Run the contract tests | `just test` (they live in `tests/contract`) |

Rules for a new or changed schema:
- Path `schemas/<group>/<name>.schema.json`, `$id` `urn:rex:contracts:<group>:<name>:v<major>`, `title` in CapitalisedName form.
- A closed object (`additionalProperties: false`) with a description on every property.
- At least one valid and three invalid examples in `examples/`.
- Update `CHANGELOG.md` and the package version in `pyproject.toml` and `package.json` according to [the versioning scheme](../../docs/architecture/versioning.md).

The decision behind this layout is [ADR-0003](../../docs/adr/0003-contracts-schema-source-of-truth.md).
