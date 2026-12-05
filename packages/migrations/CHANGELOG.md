# Changelog

All notable changes to this package are recorded here ([Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)).

## [0.1.0] - 2026-12-04

### Added
- `discover()`: reads `database/migrations/<context>/NNNN_<name>.up.sql` and `.down.sql`; reports layout problems (`MIG-NAME`, `MIG-PAIR`, `MIG-GAP`, `MIG-DUPLICATE`, `MIG-CONTEXT`, `MIG-EMPTY`, `MIG-NOTX`).
- `upgrade()`, `downgrade()`, `status()`: one schema and one history per context, one transaction per migration with lock and statement timeouts, `-- rex:no-transaction` for `CONCURRENTLY`, checksum drift and unknown-version refusal, an advisory lock per context, and a full rollback that drops the schema without `CASCADE`.
- `rex-migrate` command line (`check`, `status`, `up`, `down`, `reset`); `reset` refuses any host but this machine.
