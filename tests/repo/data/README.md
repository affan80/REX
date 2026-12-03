# Test data

`dependabot-2.0.schema.json` is the JSON Schema for `.github/dependabot.yml` published by [SchemaStore](https://github.com/SchemaStore/schemastore) (`src/schemas/json/dependabot-2.0.json`, Apache-2.0), fetched on 2026-12-03. `tests/repo/test_check_dependabot.py` validates the real configuration against it, so the file is judged by an independent description of what Dependabot accepts. Refresh it when GitHub adds options we want to use.
