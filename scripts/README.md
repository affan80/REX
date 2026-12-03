# Scripts

Repository tooling such as the docs and licence checkers. Scripts are the only files that may be executable.

The rules for working here are in [CONTRIBUTING.md](../CONTRIBUTING.md).

`bootstrap_tools.py` installs the pinned uv, just, Node.js and pnpm into a per-user cache without system changes (issue #132); see "Dev environment" in CONTRIBUTING.md.

`check_repo_files.py` fails on tracked keys, binaries, big files, symlinks and stray executable bits (issue #135); see "Dev environment" in CONTRIBUTING.md.
