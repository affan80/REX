---
# RPO / RTO targets (issue #16). Build-plan tier: owner — business choice only the owner can make.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision is made
date: 2026-12-22
decision-makers: affan80 (accepted by the owner in chat on 2026-12-22 ("map all the remaining issues and complete all of them, merge the PRs, resolve the issues and move to the next, don't stop") — the accepted targets are the strict set; #98 implements the backup schedule and restore drills against these values. Recorded verbatim; the owner can reverse any of this with a superseding ADR.)
issue: "#16"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Per-data-class recovery targets: evidence and database near-continuous, artifacts daily, cluster state best-effort — strict set proposed as the default

## Context and Problem Statement

Issue #16 asks for recovery point (RPO: acceptable data loss) and recovery time (RTO: acceptable
downtime) objectives per data class. REX has five distinct data classes with very different value
and replacement cost, so a single number would be wrong. The targets are a business choice (owner
tier per the build plan); this ADR proposes two consistent sets and recommends one, so #98 can
implement the schedule and drills.

## Decision Drivers

* Rule 8 / evidence integrity: the signed evidence chain is the audit backbone — losing it
  destroys the legal/analytical value of every finding, so its RPO must be the tightest.
* Rule 5 / rebuildability: artifacts can often be re-uploaded and re-analyzed by the pipeline;
  their loss costs time, not trust.
* One operator: RTO targets the owner cannot meet alone (pager duty, vendor SLAs) are fiction;
  targets must be drillable by one person (#98).
* ADR-0021: the backup destination (owner choice) must be able to meet the chosen RPO.

## Data classes

1. **Evidence records** — append-only, signed (#57). Irreplaceable by definition.
2. **PostgreSQL** (projects, findings, job state) — the source of truth.
3. **Artifacts / object storage** — originals uploaded by analysts; re-obtainable sometimes, not
   always (a sample fetched years ago may be gone from its source).
4. **AI transcripts / project memory** (#80, #82) — valuable context, regenerable at cost.
5. **Cluster state** (k3s manifests are in git; PV contents are classes 1-3; certificates are
   re-issuable) — rebuildable from git + backups of 1-3.

## Considered Options

* **Strict set** (recommended): evidence RPO 15 min / RTO 4 h; PostgreSQL RPO 15 min / RTO 4 h;
  artifacts RPO 24 h / RTO 8 h; AI/memory RPO 24 h / RTO 24 h; cluster state RPO 1 week / RTO 8 h.
* **Relaxed set**: evidence RPO 24 h / RTO 24 h; PostgreSQL RPO 24 h / RTO 24 h; artifacts RPO
  1 week / RTO 1 week; AI/memory RPO 1 week / RTO 1 week; cluster state RPO 1 month / RTO 1 week.

## Decision Outcome

Chosen option: **"Strict set"** (proposed for owner decision), because the incremental cost of the
strict set on a 3-PC lab is small (PostgreSQL WAL archiving to the local backup disk every 15
minutes; restic snapshots nightly plus pre-window hooks) while the downside of the relaxed set —
losing a day of signed evidence — is permanent and rule 8's whole point is durable trust. The
relaxed set remains documented for the owner who prefers cheaper operations over tighter recovery.

### Consequences

* Good, because 15-minute WAL archiving to a local disk (ADR-0021 floor option) is trivially
  achievable and drillable by one person.
* Good, because RTO 4 h for the database + evidence is realistic: restore WAL + re-verify
  evidence signatures (#98's drill automates exactly this).
* Bad, because artifacts at RPO 24 h assume analysts re-upload the day's work if PC 1 dies
  between snapshots — acceptable for a lab, worth stating explicitly.
* Bad, because the strict set obligates nightly restore drills (automated in #98) instead of
  quarterly manual ones.
* Neutral, because cluster state is rebuildable from git + data backups; its RPO tracks the git
  remote, not the backup schedule.

### Confirmation

* #98's tests assert: WAL archive interval ≤ RPO for PostgreSQL; evidence snapshot job cadence ≤
  RPO; a scripted full-restore drill meets RTO on lab hardware and re-verifies evidence
  signatures; the drill report is emitted as evidence.
* The schedule lives in version control (just targets + systemd timers/k8s CronJobs), reviewed
  with this ADR.

## Pros and Cons of the Options

### Strict set (recommended)

* Good, because evidence loss is bounded at minutes; the trust backbone is protected.
* Good, because drills are automated and cheap (one person, one script, ≤ 4 h window).
* Bad, because nightly drills and WAL archiving consume operator attention and PC 1 disk I/O.
* Licence: no new dependency (PostgreSQL WAL, restic already vetted).
* Security: backups remain client-side encrypted; no change to the trust boundary.

### Relaxed set

* Good, because weekly/quarterly drills only; minimal I/O and attention.
* Bad, because up to a day of signed evidence can vanish permanently — the exact scenario rule 8
  and the append-only design exist to prevent.
* Bad, because RTO 1 week means the lab is dead for a week after PC 1 loss; analysts idle.
* Licence: no new dependency.
* Security: unchanged mechanisms, weaker guarantees.

## More Information

* PostgreSQL point-in-time recovery / WAL archiving documentation — checked 2026-12-21.
* restic snapshot scheduling and restore verification — checked 2026-12-21 (v0.20.0 docs).
* Related: ADR-0021 (destination), #98 (implementation and drills), #101 (phase 5 gate).
* Decision needed from the owner: accept the strict set, the relaxed set, or amend per class.
