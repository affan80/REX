---
status: accepted
date: 2026-12-05
decision-makers: affan80 (Tier A technology decision under the owner's standing instruction recorded in docs/superpowers/plans/2026-12-03-build-plan.md; the owner asked on 2026-12-05 for #5 to be completed and closed; researched, scored by three judges and checked by an adversarial critic; the owner can reverse it with a superseding ADR)
issue: "#5"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Carry jobs and events on NATS JetStream, with PostgreSQL as the source of truth and consume-only worker identities

## Context and Problem Statement

The API and the scheduler on PC 1 publish **jobs** (analyse one artifact, carrying a signed execution permit and a
project scope) and **events** (status changes that other PC 1 services react to). Workers on **PC 2, which is
untrusted** and may be compromised by the samples it analyses, receive jobs from the queue over mTLS
([architecture overview](../architecture/overview.md)). The job queue and event bus (#53) needs idempotency keys,
must never retry a non-idempotent action, and carries versioned event schemas. The local dev stack had Valkey as a
"cache and queue stand-in", and no broker had been chosen (#5). Which broker should REX use?

## Decision Drivers

* **#53:** idempotency keys; non-idempotent actions never retried (at most one delivery); versioned event schemas.
* **Trust boundary B3** ([threat model](../security/threat-model.md)): the broker faces PC 2. A worker must be able
  to receive only its own kind of job, never publish jobs or events, never read another project's jobs, never replay
  (B3-2, B3-3); one project must not starve the others (B3-6).
* **Hard rule 10:** per-project isolation and budgets. **Hard rule 3:** deny by default, per identity.
* **Hard rule 14:** server and Python client licences on the allowlist (`docs/security/dependency-licenses.md`).
* **Sole maintainer on a 3-PC lab:** few moving parts, a patch cadence one person can keep, easy debugging of stuck
  jobs.
* **Fit with the service kit** (ADR-0004: Python, asyncio, asyncpg on PostgreSQL 18).

## Considered Options

* NATS Server with JetStream
* RabbitMQ (quorum queues)
* A PostgreSQL queue (`SELECT … FOR UPDATE SKIP LOCKED`) behind a new mTLS dispatch API on PC 1
* Valkey Streams (consumer groups)
* Apache Kafka (KRaft)
* Redis 8 (excluded: licence)
* Redpanda (excluded: licence)

## Decision Outcome

Chosen option: **"NATS JetStream"**, nats-server 2.15.3 or later, one node with the file store on PC 1 to start. It
scored highest (security 4, operability 4, scalability 5; total 13, against 10 for RabbitMQ and 9 for the PostgreSQL
queue). It is the only option that does each of REX's hard requirements natively: the client certificate is the
identity (`verify_and_map`); per-identity publish and subscribe allow lists let a worker do nothing but pull and
acknowledge its own pre-created consumer; `MaxDeliver=1` gives at most one delivery; `Nats-Msg-Id` deduplicates
publishes; accounts keep workers apart from PC 1 services, and per-subject stream limits
(`max_msgs_per_subject` with `discard_new_per_subject`) give per-project caps that refuse new messages instead of
dropping old ones.

**PostgreSQL stays the source of truth.** NATS carries jobs to workers and events between services; it never holds
the only copy of anything that matters.

The decision holds only with the **conditions** below, met in the same pull request as the code they concern
(mapped under "Confirmation").

1. **Server configuration.** nats-server **2.15.3 or later** (it includes the fix for every advisory of the past
   twelve months), pinned by digest. REX's own configuration file, **never the image's default**, which opens a cluster port
   with a fixed route password. One client listener, **mTLS only** with `verify_and_map`; no password, token or
   `no_auth_user` identities in production. Cluster, gateway, leafnode, MQTT and WebSocket listeners and auth callout
   stay off. The monitoring port (`/healthz`, `/jsz`) is reachable from PC 1 only. Advisories are watched and patched
   within 7 days (critical or high) or 30 days (others).
2. **Consume-only worker identities.** Workers are in their own account. The job streams live in a jobs account that
   exports to the worker account only the consumer-API and ack subjects of the workers' own consumers, and the worker
   account imports those and nothing else. A worker identity may publish only to
   `$JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer>` and `$JS.ACK.<stream>.<consumer>.>` for its own consumer, and
   subscribe only to its own inbox; it cannot publish jobs or events, create or change streams or consumers, or read
   another stream. Regression tests show each of these is refused, that a certificate identity cannot log in by
   password on any listener, and that deny rules hold: the two advisory classes that touched exactly this, fixed from
   2.15.0 (and 2.14.4, 2.12.14). The suite runs on every NATS upgrade.
3. **Streams and consumers as code.** Streams, consumers and accounts are declared in the repository and applied by a
   PC 1 admin identity, never created by clients. One stream per job kind, with the project in the subject
   (`jobs.<kind>.<project>`); durable pull consumers with explicit ack, `MaxDeliver=1`, a bounded `MaxAckPending`
   and an `AckWait` (set per consumer, so per job kind) longer than that kind's longest job deadline. Per-project caps
   use `max_msgs_per_subject` with `discard_new_per_subject`; they count messages, not bytes.
4. **At most once, owned by PostgreSQL.** Each job row in PostgreSQL has a deadline. A reaper in the scheduler marks
   an overdue job `lost` and records it as dead-lettered; the max-deliveries advisory is only a hint, because it is
   not stored. **A lost job is never redelivered**: running it again is a deliberate action that creates a new job,
   with a new permit and a new idempotency key.
5. **Transactional outbox and idempotency.** A job or event is written to PostgreSQL together with an outbox row in
   one transaction, and a relay publishes it with `Nats-Msg-Id` set to the job or event id, marking the row published.
   Idempotency keys are a unique index in PostgreSQL. The `Nats-Msg-Id` window (2 minutes by default) is a
   convenience, not the guarantee: a regression test shows that a duplicate publish after the window still yields
   only one signed result, because permits are single use (nonce and expiry) and the evidence service checks them
   against PostgreSQL (B3-3; the permit protocol is decided in issue #8).
6. **Budgets before the broker.** The scheduler enforces each project's queue budget before publishing (B3-6); stream
   limits are the backstop.
7. **Events stay on PC 1.** Events are published and consumed by PC 1 services in their own account; the worker
   account imports nothing from it. Event payloads are versioned JSON Schema contracts in `packages/contracts`
   (ADR-0003).
8. **Disposable broker state.** NATS data is not backed up. Recovery is re-applying the declared streams and
   consumers and re-publishing outbox rows that are still unpublished or queued; a drill proves it. Moving to a
   three-node cluster with three replicas is planned for when a second worker machine is added or uptime starts to
   matter.
9. **A small interface.** Services use a small internal interface (`publish(message, key)`, `receive`, `ack`,
   `dead_letter`, `subscribe`), so NATS-specific features stay in one module and a contract test suite runs against
   it. That keeps the fallback below cheap.

### Consequences

* Good, because PC 2's access is enforced by the broker per certificate, not by trusting the worker: a compromised
  worker can pull and acknowledge its own jobs and nothing else.
* Good, because at-most-once delivery, deduplication, budgets and health checks are native, so little bespoke code
  sits on the security boundary.
* Good, because it is one small Go binary with a clear path from one node to a cluster.
* Bad, because it is a new stateful service on PC 1, and its advisory rate (57 in twelve months, all patched) means
  regular upgrades; conditions 1 and 2 make each upgrade carry its own authorization tests.
* Bad, because the outbox relay and the job reaper are still REX code (conditions 4 and 5); NATS does not remove
  them.
* Neutral, because the dev stack uses a generated password for now; mTLS and the worker permission tests arrive with
  #53 (see "Confirmation").

### Confirmation

* **Now (this pull request):** the local dev stack runs `nats:2.15.3-alpine` pinned by digest, with JetStream on the
  file store, REX's own configuration (`infrastructure/compose/nats/nats.conf`), all capabilities dropped, a
  read-only root filesystem, only the client port published and a generated password.
  `tests/repo/test_dev_stack.py::test_broker_is_the_adr_0008_product_on_its_own_config_with_only_the_client_port`
  (run in CI) fails if any of that changes. The real-stack tests in `tests/integration/test_compose_stack.py` pass
  when run locally with `REX_STACK_TESTS=1` (CI runs them from #29). They check that anonymous and wrong-password
  clients are refused, that JetStream answers, that the broker is healthy, and that a stored message survives
  `just down` and `just up`.
* **#53 (job queue and event bus):** conditions 2, 3, 4, 5 (outbox, `Nats-Msg-Id`, the idempotency-key unique
  index), 7 and 9, including the worker-permission regression tests, and mTLS in the dev stack with a throwaway
  certificate authority generated at setup (the certificate-authority choice is made in #53's plan, as the build plan
  requires).
* **#76 (scheduler):** condition 6, budgets enforced before publishing.
* **#55 (execution permits) and #57 (evidence core):** the end of condition 5, the test that a duplicate publish
  after the deduplication window still yields one signed result, which needs single-use permits and the evidence
  service.
* **#54 (worker runtime):** workers use only their consume-only identity (condition 2).
* **#97 (k3s deployment):** conditions 1 and 8 in production: digest pin, mTLS listener, monitoring reachable from
  PC 1 only, network policy so PC 2 reaches only the client port, and the recovery drill.
* **#96 (observability):** consumer pending and ack-pending counts from `/jsz`, and dead-lettered job counts.

### Revisit

Supersede this ADR in favour of the PostgreSQL queue behind an mTLS dispatch API if a new critical advisory in NATS's
authentication or authorization path is published after 2026-12-05 and affects a configuration that meets condition
1, or if an advisory stays unpatched past condition 1's deadline. (The three critical advisories of the past twelve
months, all fixed, are the baseline this ADR was decided on.)
Revisit RabbitMQ only if a need appears that NATS cannot meet.

## Pros and Cons of the Options

Versions, licences, semantics and advisories were read on 2026-12-05 (sources under "More Information"). Security
(S), operability (O) and scalability (Sc) scores are from three independent judges, 1 to 5.

### NATS JetStream (S 4, O 4, Sc 5), chosen

* Good, because the certificate is the identity, permissions are per identity and per subject, accounts isolate
  tenants, and `MaxDeliver=1`, `Nats-Msg-Id` deduplication, stream limits with discard-new and `/healthz` are native.
* Good, because pull consumers let workers on any machine share work, and a cluster can be added later.
* Bad, because 57 advisories in twelve months (3 critical, 30 high), all fixed by 2.15.3. Most were in MQTT,
  leafnodes and auth callout, which stay off. Two touched REX's own controls: a certificate-mapped identity could log
  in by password on another listener, and queue-scoped deny rules were inconsistently enforced (condition 2).
* Bad, because the image's default configuration opens a cluster port with a fixed route password (condition 1).
* Licence: `Apache-2.0`, allowed. In 2025 Synadia announced a move to BUSL; after the CNCF settlement of 2025-05-01
  the server stays Apache-2.0 under the CNCF. Client nats-py 2.17.0, `Apache-2.0`.

### RabbitMQ, quorum queues (S 3, O 3, Sc 4)

* Good, because per-vhost read, write and configure permissions can make a worker consume-only; certificate login,
  dead-letter exchanges, a built-in Prometheus endpoint and a management UI exist.
* Bad, because 95 advisories in twelve months (all fixed in 4.4.1), including vhost and authorization bypasses; the
  Erlang runtime and management UI add surface; at most once needs auto-ack consumers, and a `delivery-limit` of 0 or
  1 is not documented (the default is 20); no native deduplication.
* Licence: `MPL-2.0`, allowed. Client aio-pika 10.2.3, `Apache-2.0`.

### PostgreSQL queue behind an mTLS dispatch API (S 2, O 4, Sc 3)

* Good, because nothing new runs: jobs, idempotency keys, the outbox and dead letters live in the database that is
  already backed up and monitored, and a stuck job is one query away.
* Bad, because workers must not hold database credentials (B3-2), so REX would have to write and maintain a new mTLS
  dispatch API on the security boundary; without it, a compromised worker reaches the main database. Event fan-out
  needs LISTEN/NOTIFY and polling; it scales up, not out.
* Licence: PostgreSQL itself is used under the existing exception; plain SQL with asyncpg adds nothing. pgmq would
  need a new exception (PostgreSQL licence) and a different Postgres image; procrastinate is MIT but depends on
  psycopg, which is `LGPL-3.0-only` and not allowed as a linked dependency.
* Named fallback (see "Revisit").

### Valkey Streams (S 2, O 3, Sc 3)

* Good, because Valkey already runs in the dev stack; 9 advisories in twelve months, all patched.
* Bad, because reading from a consumer group is a write command, so a worker needs write access to the stream key;
  consumer names are chosen by the client, so a worker can pose as another consumer and re-read its pending jobs; a
  certificate that matches no user falls back to the `default` user; there is no maximum delivery count, no
  deduplication and no dead-lettering; persistence is off by default; the only budget is `MAXLEN`, which deletes
  messages.
* Licence: `BSD-3-Clause`, allowed. Client valkey 6.2.0, `MIT`.

### Apache Kafka, KRaft (S 1, O 1, Sc 2)

* Good, because it scales furthest and has mature ACLs.
* Bad, because a consumer allowed to read its group can reset offsets and replay jobs; share groups require a
  delivery limit between 2 and 10, so at most one delivery is impossible; CVE-2026-41115 is listed with no fixed
  release; a JVM cluster is far too heavy for one maintainer and long-running jobs fight consumer rebalances.
* Licence: `Apache-2.0`, allowed. Client aiokafka 0.15.0, `Apache-2.0`.

### Redis 8 (excluded)

* Licence: `RSALv2`, `SSPLv1` or `AGPL-3.0` since Redis 8, none allowed.

### Redpanda (excluded)

* Licence: Business Source License 1.1 and the Redpanda Community License, not allowed.

## Adversarial check

A critic argued against NATS. Its objections and the answers:

1. *"Never retried" breaks down when a worker crashes mid-job: the message waits for `AckWait`, which may be hours,
   and the max-deliveries advisory is not stored.* Answer: condition 4. PostgreSQL owns the job's deadline, a reaper
   marks overdue jobs `lost`, and re-running is a new job, never a redelivery.
2. *Untrusted PC 2 talks straight to third-party code with a heavy advisory record, and two advisories hit exactly
   REX's controls. A two-endpoint dispatch API would be code REX controls.* The critic judged this the closest to
   flipping the decision. Answer: conditions 1 and 2 (minimal listeners, network policy so PC 2 reaches only the
   client port, a 7-day patch rule, the authorization suite on every upgrade), and "Revisit" names the PostgreSQL
   dispatch API as the fallback on a second critical advisory in that path.
3. *The outbox relay is still needed, and the 2-minute deduplication window is short.* Answer: condition 5 (message id
   equals job id, published state in PostgreSQL, single-use permits as the final check, with a test after the
   window).
4. *If dev uses passwords, the password-against-certificate advisory class is never exercised.* Answer: dev mTLS and
   the worker permission tests are part of #53, recorded under "Confirmation".
5. *A single node loses queued jobs with its disk, and hand-made streams drift.* Answer: condition 8 (broker state is
   disposable and rebuilt from code and the outbox, with a drill) and condition 3 (streams as code).

The critic's verdict: none of these flips the decision on its own, provided the conditions are hard requirements;
they are.

## More Information

Sources, read 2026-12-05 (GitHub data through the authenticated GitHub API):

* NATS: `nats-io/nats-server` releases (v2.15.3, 2026-11-11), `LICENSE`, the security advisories of the past twelve
  months; `server/consumer.go`, `server/stream.go` and `server/monitor.go` at v2.15.3 (ack policies, `MaxDeliver`,
  `AckWait` default 30 s, duplicates window default 2 min, `/healthz` options); docs.nats.io authorization and TLS
  pages; `nats-io/nats-docker` `2.15.x/alpine3.25` Dockerfile, entrypoint and default `nats-server.conf`; the image
  digest from `docker buildx imagetools inspect nats:2.15.3-alpine`; CNCF announcement of 2025-05-01 on NATS.
* RabbitMQ: `rabbitmq/rabbitmq-server` releases (v4.4.1), `LICENSE`, advisories; rabbitmq.com quorum queue,
  access-control and Prometheus pages.
* PostgreSQL queues: `pgmq/pgmq` (v1.13.2, licence, advisories); `procrastinate-org/procrastinate` 3.12.0
  `pyproject.toml`; psycopg's licence on PyPI.
* Valkey: `valkey-io/valkey` releases (9.2.1), `COPYING`, advisories, `valkey.conf` at 9.2.1; valkey.io streams, ACL,
  `XREADGROUP` and `XADD` pages.
* Kafka: tags and the downloads page (4.4.0), `ShareGroupConfig.java` and the authorization docs at 4.4.0, the
  project's CVE list.
* Redis: `LICENSE.txt` of 8.12.1. Redpanda: `licenses/` at v26.2.2.
* Python clients from PyPI: nats-py 2.17.0, aio-pika 10.2.3, valkey 6.2.0, aiokafka 0.15.0, pgmq 1.1.5.

Follow-ups: #53 (job queue and event bus), #54 (worker runtime), #76 (scheduler), #55 and #57 (permits and evidence),
#97 (k3s deployment), #96 (observability), #59
(gate). Revisit as described above.
