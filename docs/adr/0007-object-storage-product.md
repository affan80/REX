---
status: accepted
date: 2026-12-05
decision-makers: affan80 (Tier A technology decision under the owner's standing instruction recorded in docs/superpowers/plans/2026-12-03-build-plan.md; the owner asked on 2026-12-05 for #4 to be completed and closed; researched, scored by three judges and checked by an adversarial critic; the owner can reverse it with a superseding ADR)
issue: "#4"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Store artifacts in Versity S3 Gateway on its POSIX backend, on an encrypted volume on PC 1, behind a pre-signed-only path for workers

## Context and Problem Statement

REX keeps uploaded artifacts (untrusted samples up to 2 GB, hard rule 4) and the derived outputs of analysis in
S3-compatible object storage on **PC 1**, the trusted control plane
([architecture overview](../architecture/overview.md)). The API streams uploads in and never parses them (rule 2);
workers on PC 2 get one short-lived, pre-signed link to one object per job and hold no storage credentials; the
evidence service writes derived outputs. The local dev stack uses an S3 stand-in, but no product was chosen for
non-local environments (#4), and the storage integration (#49) and the Phase 1 gate (#59) wait for it. MinIO, the
usual default, is AGPL-3.0 and its community repository has been archived. Which S3-compatible product should REX run?

## Decision Drivers

* **#49:** encryption at rest; short-lived, project-scoped download URLs; a quarantine bucket separate from derived
  outputs.
* **Threat model B2** ([threat-model.md](../security/threat-model.md)): per-project namespace (rule 10, B2-2);
  content-addressed objects whose SHA-256 is re-checked before a job is issued (B2-3); pre-signed links for one
  object, short expiry, bound to the project (B2-4).
* **Hard rule 2 and boundary B3:** untrusted PC 2 must not be able to turn a storage bug into access to every
  sample.
* **Hard rule 14:** the product's licence is on the allowlist (`docs/security/dependency-licenses.md`); images pinned.
* **Sole maintainer on a 3-PC lab:** few moving parts, a patch cadence one person can keep, backup and restore that is
  easy to prove.
* **Security record:** how many advisories, of what kind, and how quickly they are fixed.
* **Portability:** REX uses only the plain S3 subset, so it can move to another product without rewriting code.

## Considered Options

* Versity S3 Gateway (POSIX backend)
* SeaweedFS
* RustFS
* Zenko CloudServer
* Ceph RADOS Gateway (with Rook)
* AWS S3 (managed)
* Garage (excluded: AGPL-3.0)
* MinIO community edition (excluded: AGPL-3.0, archived)

## Decision Outcome

Chosen option: **"Versity S3 Gateway"**, run as one stateless binary that serves S3 over a directory on an encrypted
volume on PC 1. It scored highest overall (security 4, operability 4, scalability 3; total 11, against 10 for
SeaweedFS, 10 for AWS S3, which is ruled out by the trust boundary, and 8 for Ceph). REX needs only a small S3 subset (put, multipart, get, head, delete, list, SigV4 pre-signed
GET and PUT, bucket policies) plus REX's own SHA-256 re-check. Versity gives exactly that with the least code and the
cleanest fix record: 9 advisories, all patched. SeaweedFS had 57 in 2026, five with ranges that still include its
latest release.

The decision holds only with the **conditions** below. Each is met in the same pull request as the code it concerns:
the storage integration (#49), the worker runtime (#54), the k3s deployment (#97) and the observability stack (#96),
as listed under "Confirmation".

1. **Version and image.** `versity/versitygw` **v1.11.0 or later** (the release that fixes pre-signed SigV4 requests
   being retargeted to another bucket), pinned by digest in compose and in the k3s manifests (#97); licence recorded in
   `infrastructure/compose/image-licenses.yaml`. Its security advisories are watched and an advisory is patched within
   7 days (critical) or 30 days (others).
2. **Identity.** File-based IAM (`--iam-dir`) with one credential per REX service (API, evidence service), each scoped
   by policy to the buckets it needs. **Never the LDAP backend** (CVE-2026-64854, a pre-auth LDAP filter injection
   that leaked secret keys). The root credential is used only to provision accounts.
3. **Workers never reach the storage port.** PC 2 reaches objects only through a path on PC 1 that accepts nothing but
   a query-signed GET or PUT of a single key (a filtering proxy, or the API streaming the object). The gateway listens
   on PC 1's internal network only. **The admin API is on a Unix socket only** (`--admin-port` set to a socket path):
   without that flag the gateway serves its admin API on the S3 port itself. `--admin-path-prefix`, `--webui`,
   `--website`, `--pprof`, event sinks and `--log-level unsafe` (which logs secrets) stay off. The health path
   (`--health /health`) shadows a bucket named `health`, so no bucket is given that name.
4. **Pre-signing.** Only the API signs, with a least-privilege identity for the project; one object, one method,
   minutes of expiry; URLs are built from the configured endpoint, never from request headers. Regression tests prove
   that a pre-signed URL cannot be moved to another key, bucket or project, and that it expires.
5. **Layout and isolation.** Separate buckets for quarantine and derived outputs. Object keys are
   `projects/<project-id>/sha256/<digest>`, with **no deduplication across projects** (it would reveal that another
   project holds the same file). A contract test proves that project A's credentials and links cannot read project B.
   The SHA-256 re-check before each job stays the integrity control; Object Lock is not relied on alone.
6. **Encryption at rest is volume encryption.** Versity has no SSE-S3 or SSE-KMS (both return NotImplemented). It
   does support SSE-C, but SSE-C means REX would hold a key per object and send it on every request, including in
   what workers fetch: that is key custody REX has not decided (#8), so SSE-C is not used. The data, versioning and
   IAM directories sit on a **LUKS2** volume instead. This protects a stolen,
   repaired or discarded disk and offline copies of it. It does not protect against an attacker who controls the
   running host or the gateway; conditions 2 to 5 and the hardening in condition 7 address those. The unlock method
   for an unattended reboot (TPM2-bound key, or a passphrase at boot) and where the recovery key is kept offline are
   recorded in the PC 1 runbook. Backups are encrypted separately, because LUKS does not travel with a copy. If
   per-project keys or crypto-shredding are needed later, they are added as envelope encryption with a vetted library
   in REX (rule 11), not as a custom scheme.
7. **Hardened container.** Runs as a non-root user, all capabilities dropped, `no-new-privileges`, read-only root
   filesystem, only the data directories mounted, so a path traversal like CVE-2026-64853 cannot reach host files.
8. **Filesystem, backup and restore.** XFS (or ext4 with tested extended-attribute limits) on LVM, so it can be grown in
   place. Object metadata lives in extended attributes, so backups must keep them (for example `rsync -X`, or a tool
   checked to keep them). A restore drill runs before go-live and then on a schedule: restore to a clean host, keep the
   extended attributes, and re-check every object's SHA-256 against the database. Free space is alerted on; multipart
   uploads of 2 GB need room on the same filesystem.
9. **Observability.** The access log and the health endpoint (`--health`) feed monitoring; metrics go out as StatsD
   (the gateway does not expose Prometheus metrics), received by the telemetry collector (#96).
10. **Portability.** Platform code uses only the plain S3 subset through a standard SDK, nothing Versity-specific. The
   storage contract tests run against the local dev stack, which uses the same product (see "Confirmation").

### Consequences

* Good, because the attack surface is the smallest of the options: one binary, no cluster, the admin API movable
  off the network to a Unix socket, and objects are plain files.
* Good, because backup, restore and recovery are ordinary filesystem operations a sole maintainer already knows; moving
  away later is an S3-to-S3 copy.
* Good, because the dev stack and production run the same product, so the integration tests exercise the real thing.
* Bad, because there is no SSE-S3 or SSE-KMS: encryption at rest depends on the volume (condition 6), and
  per-project cryptographic separation, if wanted later, is REX's own work.
* Bad, because growth is bounded by one filesystem on one node; more capacity means growing the volume, and more
  nodes means a shared filesystem or migrating to a clustered product.
* Bad, because the project depends on one company (Versity Software) and a small core team; the exit plan is
  condition 10 plus the S3-to-S3 copy.
* Neutral, because the gateway has had path traversal and SigV4 bugs of its own; conditions 1, 3, 4 and 7 contain that
  class of bug rather than assume it is gone.

### Confirmation

* **Now (this pull request):** the local dev stack runs `versity/versitygw` v1.11.0 pinned by digest, with all
  capabilities dropped, `no-new-privileges`, a read-only root filesystem, file-based IAM, the admin API on a Unix
  socket and no other optional servers;
  `tests/repo/test_dev_stack.py::test_object_store_is_the_adr_0007_product_hardened_and_without_optional_servers`
  (run in CI) fails if any of that changes. Its licence is recorded. The real-stack tests in
  `tests/integration/test_compose_stack.py` pass against it when run locally with `REX_STACK_TESTS=1` (CI runs them
  from #29): localhost-only ports, healthcheck, credentials only in `.env`, unauthenticated and wrongly signed
  requests refused, a signed round trip, an object surviving `just down` and `just up`, and the start-up banner
  showing the S3 port serves S3 only while the admin socket exists. The image runs as root and a Docker named volume is created owned by root,
  so the dev stack keeps the image's user (with no capabilities); the non-root user of condition 7 is set in the k3s
  manifests, where the volume's ownership comes from the pod's `fsGroup`.
* **#49 (storage integration):** conditions 2, 4, 5 and 10: per-service identities, pre-signing, the bucket layout and
  key scheme, the cross-project and pre-signed-URL regression tests (threat model B2-2 to B2-4).
* **#54 (worker runtime):** condition 3, the worker path to storage.
* **#97 (k3s deployment):** conditions 1, 6, 7 and 8 in production: digest pin, LUKS2 volume and unlock method,
  non-root user, filesystem, backup and the restore drill.
* **#96 (observability):** condition 9, the StatsD receiver and access-log collection.
* `just guards` stays green.

### Revisit

Supersede this ADR if any of these holds: REX needs more than one storage node; per-project keys become a requirement
that is better met by a product with SSE-KMS and a KMS than by envelope encryption in REX; Versity's maintenance stops
or an advisory stays unpatched past condition 1's deadline. The natural next candidates are SeaweedFS (if its advisory
rate falls) and Ceph RGW (if the lab grows to several storage nodes).

## Pros and Cons of the Options

Versions, licences, features and advisories were read on 2026-12-05 from each project's releases, `LICENSE` file,
official documentation and GitHub security advisories (sources under "More Information"). Security (S), operability
(O) and scalability (Sc) scores are from three independent judges, 1 to 5.

### Versity S3 Gateway (S 4, O 4, Sc 3), chosen

* Good, because it is one stateless Go binary over a POSIX directory; web UI, website, pprof and event sinks are off
  unless configured, and the admin API can be moved to a Unix socket (by default it shares the S3 port); health
  endpoint, access log and StatsD metrics.
* Good, because it implements SigV4 and pre-signed URLs, multipart, bucket and IAM policies, versioning (with
  `--versioning-dir`) and Object Lock on the POSIX backend.
* Good, because its 9 advisories are all patched, and releases come every 2 to 4 weeks (v1.11.0, 2026-11-06).
* Bad, because it has no SSE-S3 or SSE-KMS, only SSE-C (condition 6), the LDAP IAM backend had a critical pre-auth bug (condition 2), and it has
  had a CopyObject path traversal and pre-signed retargeting (conditions 1, 3, 7).
* Bad, because one filesystem is the growth ceiling, and object metadata depends on extended attributes (condition 8).
* Licence: `Apache-2.0` (unchanged since 2023), allowed. Image `versity/versitygw` (Alpine base).
* Security: small surface; containment conditions answer its bug history.

### SeaweedFS (S 2, O 3, Sc 5)

* Good, because it is built to scale out from one binary, with no external database; full S3 feature set including
  SSE-S3, SSE-C, SSE-KMS, Object Lock, versioning and bucket policies; very active (4.56, 2026-11-30, weekly
  releases); already the local stand-in until this ADR.
* Bad, because of its 2026 security record: 57 advisories. They include an unauthenticated IAM gRPC service allowing
  admin takeover, pre-signed URLs retargetable through `X-Forwarded-Host`, a bucket-policy Allow overriding an
  explicit Deny, cross-tenant path traversals and many SSRFs. **Five have ranges that include 4.56, with no fix found
  in the 4.49 to 4.56 release notes:** GHSA-p983-2j86-34vj (critical, STS credentials recoverable from the session
  token), GHSA-25hp-4mw7-9c75 (critical, unauthenticated S3 Tables and Iceberg admin), GHSA-m3m8-mrgq-hf9h (critical,
  `weed admin` unauthenticated by default), GHSA-whp2-qr7v-7cf3 (high, DeleteBucket ignores Object Lock) and
  GHSA-f27v-hgj3-g9xg (medium, bucket existence oracle).
* Bad, because its scope (S3 Tables, vectors, SFTP, WebDAV, tiering, admin UI) is far wider than REX needs; turning
  features off reduces exposure but leaves REX depending on that configuration staying right, release after release.
* Licence: `Apache-2.0`, allowed (a commercial Enterprise edition also exists).
* Security: the open advisories can mostly be avoided by not running STS, S3 Tables or `weed admin`, but the rate and
  kind of bugs in its authorization core weigh against it.

### RustFS (S 2, O 2, Sc 3)

* Good, because it is a single binary with SSE-S3, SSE-C, SSE-KMS, Object Lock, versioning, IAM and bucket policies;
  very active (1.0.7, 2026-11-26).
* Bad, because it reached general availability only about six weeks ago and had 42 advisories in about six months
  (all now patched), including a hard-coded RSA private key, a default internode secret, root backdoor accounts through
  IAM import and Object Lock bypasses: a weak secure-by-default record.
* Bad, because production SSE needs Vault or AWS KMS (its local key backends are for development only), and a
  single-drive deployment cannot be expanded in place.
* Licence: `Apache-2.0`, allowed.

### Zenko CloudServer (S 2, O 2, Sc 2)

* Good, because it is Apache-2.0 and actively released (9.6.3, 2026-12-02), with bucket policies and Object Lock.
* Bad, because real IAM is Scality's proprietary "Vault"; the open edition has only static account files. Its
  documentation is out of date, several release branches run in parallel, and SSE support could not be confirmed.
  No published advisories, which shows little either way.
* Licence: `Apache-2.0`, allowed.

### Ceph RADOS Gateway with Rook (S 3, O 1, Sc 4)

* Good, because it is mature, scales out furthest, has a real SSE-KMS (Vault, KMIP, Barbican) and a security team;
  its 2026 CVEs (SigV4 verifier, STS token forgery) are fixed in 20.2.4 and 19.2.6. Current: Umbrella 21.2.0, Tentacle
  20.2.5; Rook 1.21.3 (Apache-2.0).
* Bad, because it needs monitor, manager, OSD and gateway daemons, raw disks and several GB of memory per OSD: far too
  much for one node and one maintainer, and SSE-S3 needs Vault.
* Licence: `LGPL-2.1 OR LGPL-3.0` for the core (documentation partly CC-BY-SA-3.0): **not on the allowlist**; it
  would need a documented exception as a separate service.

### AWS S3, managed (S 2, O 3, Sc 5)

* Good, because it is the reference S3 API with full encryption, Object Lock and versioning, and nothing to patch.
* Bad, because samples and outputs would leave PC 1, the trusted store, and PC 2 would need a path to the internet
  outside the PC 3 gateway's control. It adds a cloud credential. The acceptable use policy neither permits nor
  forbids research malware, and AWS may remove such content or suspend the account.
* Licence: proprietary service (not a dependency); the trust boundary rules it out, not the licence.

### Garage (excluded)

* Licence: `AGPL-3.0-only` since 2021, which the policy denies. It also lacks SSE-S3, Object Lock, versioning and
  bucket policies.

### MinIO community edition (excluded)

* Licence: `AGPL-3.0-only`, denied. The repository is archived ("no longer maintained", last release
  RELEASE.2025-10-15T17-29-55Z) and 2026 advisories, including unauthenticated object writes, will not be fixed there.

## Adversarial check

A critic argued against Versity. Its objections and the answers:

1. *LUKS protects a powered-off disk, not a running host, so it is weaker than it sounds.* Answer: true, and the
   alternatives are no better in this lab. SeaweedFS's SSE-S3 keeps its key on the same host, and SSE-KMS needs a
   separate KMS that REX does not have (key custody is open in #8). Condition 6 names what LUKS covers and what it
   does not, requires separately encrypted backups and a recorded unlock method.
2. *Per-project isolation is policy only, and content addressing could leak across projects.* Answer: condition 5
   (project-prefixed keys, no cross-project deduplication, a cross-project contract test); envelope encryption with a
   vetted library if crypto-shredding is needed later.
3. *Untrusted PC 2 would talk straight to the server that holds every sample, and Versity has had exactly the bugs a
   worker would use.* Answer: condition 3, which makes the pre-signed-only path mandatory. This applies to any product.
4. *The POSIX backend depends on extended attributes, free space and one filesystem.* Answer: condition 8 (filesystem
   choice, extended attributes in the restore drill, space alerts, growth by LVM, exit by S3-to-S3 copy).
5. *Observability and vendor risk.* Answer: conditions 9 and 10 and the "Revisit" triggers.

The critic's view was that nothing flips the decision, provided condition 3 is mandatory; it is.

## More Information

Sources, read 2026-12-05 (GitHub data through the authenticated GitHub API, because unauthenticated fetches were
refused):

* Versity: `versity/versitygw` releases (v1.11.0, 2026-11-06), `LICENSE`, security advisories, README,
  `cmd/versitygw/main.go` at v1.11.0 (flags `--health`, `--iam-dir`, `--admin-port`, `--webui`, StatsD metrics),
  `Dockerfile` and `docker-entrypoint.sh` at v1.11.0, `s3api/utils/ssec.go` (SSE-S3 and SSE-KMS not implemented, SSE-C validated), the wiki page
  "Incompatibilities With AWS S3"; image digest from `docker buildx imagetools inspect versity/versitygw:v1.11.0`.
* SeaweedFS: `seaweedfs/seaweedfs` releases (4.49 to 4.56), `LICENSE`, the 57 security advisories published in 2026
  and their vulnerable ranges, wiki pages "Amazon-S3-API" and "Server-Side-Encryption".
* RustFS: `rustfs/rustfs` releases, `LICENSE` history, security advisories; `docs.rustfs.com` encryption and container
  pages.
* Zenko CloudServer: `scality/cloudserver` releases, `LICENSE`, README, `docs/BUCKET_POLICIES.md`.
* Ceph: `docs.ceph.com/en/latest/releases/`, `radosgw/encryption/`, `radosgw/s3/`, the `COPYING` file; Rook releases.
* Garage: `garagehq.deuxfleurs.fr` S3 compatibility page and the `LICENSE` on its official GitHub mirror (the forge
  refused automated requests).
* MinIO: `minio/minio` repository metadata (archived), README and security advisories.
* AWS: the acceptable use policy at `aws.amazon.com/aup/` (the customer agreement was not read).

Follow-ups: #49 (storage integration), #54 (worker path), #97 (k3s deployment), #96 (StatsD receiver and access
logs), #50 (upload streaming into the quarantine bucket), #59 (gate). Revisit as described above.
