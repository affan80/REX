# Backup and recovery (issue #98)

Implements the accepted ADRs:

- **ADR-0021** — destination: an encrypted **restic** repository on the second
  disk attached to PC 1. An off-site copy (S3-compatible, client-side encrypted
  by restic) is the documented second layer; it is an operational upgrade, not
  a separate policy.
- **ADR-0022 (strict set)** — RPO/RTO targets:

  | target    | RPO     | RTO   | cadence           |
  | --------- | ------- | ----- | ----------------- |
  | evidence  | 15 min  | 4 h   | continuous WAL + nightly restic |
  | postgres  | 15 min  | 4 h   | continuous WAL + nightly restic |
  | artifacts | 24 h    | 8 h   | nightly restic    |
  | memory    | 24 h    | 24 h  | nightly restic    |
  | cluster   | 1 week  | 8 h   | weekly restic     |

## Schedule (version control is the source of truth)

- **continuous WAL archiving** for PostgreSQL (feeds the 15-min RPO for
  evidence + postgres); restic snapshots nightly plus pre-window hooks.
- **nightly restic snapshot** for artifacts and memory.
- **weekly restic snapshot** for cluster state (rebuildable from git plus the
  data backups).
- Retention: 30 nightly snapshots, 12 weekly snapshots, 12 monthly snapshots
  (`restic forget --keep-daily 30 --keep-weekly 12 --keep-monthly 12`).
- The optional off-site copy runs after each nightly snapshot
  (`restic copy`), so the second layer never blocks the primary window.

## Encryption

Every snapshot goes into the restic repository; restic encrypts with AES-256
and authenticates with Poly1305 under the repository key (rule 11: vetted
crypto only). The repository key lives on PC 1 and is backed up **separately**
from the data (a backup of encrypted data without its key is not a backup).

## Restore drill

`restore_drill.py` is the drill judge:

1. read the freshest restic snapshot age per target,
2. fail the drill if any age exceeds the target's RPO (`FAIL-RPO`),
3. restore into the scratch volume and measure the wall-clock time; fail if
   the measurement exceeds the RTO budget (`FAIL-RTO`),
4. fail closed if the repository is not encrypted (`FAIL-ENCRYPTION`).

The drill emits a JSON manifest (verdict, per-target snapshot ages,
violations) that is hashed into the evidence chain (rule 8), so "the drill
passed" is a claim with a record, not a memory.
