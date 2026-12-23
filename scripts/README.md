# Scripts

Repository tooling such as the docs and licence checkers. Scripts are the only files that may be executable.

The rules for working here are in [CONTRIBUTING.md](../CONTRIBUTING.md).

`bootstrap_tools.py` installs the pinned uv, just, Node.js and pnpm into a per-user cache without system changes (issue #132); see "Dev environment" in CONTRIBUTING.md.

`ci_passed.py` decides the required `CI passed` check from every CI job's result; a skipped guard fails it (issue #135).
`check_pr_policy.py` runs in CI only: agent configuration needs a link to the owner's comment on the linked issue, and a `security` pull request needs a security test (issue #135).
`check_repo_files.py` fails on tracked keys, binaries, big files, symlinks and stray executable bits (issue #135); see "Dev environment" in CONTRIBUTING.md.
`new_service.py` creates a service, worker or package from the reference template, regenerates the workspace member line and `uv.lock`, and never overwrites a folder (issue #134); see docs/architecture/service-conventions.md.
`gen_openapi.py` writes `docs/api/openapi.json` from the reference service and checks it is current; `check_api_breaking.py` fails a breaking API change without a new major (issue #86); see docs/api/README.md.
`gen_ts_sdk.py` generates the TypeScript SDK's types and methods from `docs/api/openapi.json` and checks them (issue #88); see packages/typescript-sdk/README.md.
