# Local dev stack

`compose.yaml` starts the services REX's code will need while you develop (issue #43). **It is for local development only**: production storage, brokers and observability are separate decisions (ADRs #4 to #6, #96).

```bash
just up      # create credentials if needed, start everything, wait until healthy
just down    # stop; your data is kept
just reset   # stop and delete the data
```

| Service | Image (pinned by digest in `compose.yaml`) | Host address | Notes |
|---|---|---|---|
| `postgres` | `pgvector/pgvector` 0.8.7 on PostgreSQL 18 | `127.0.0.1:15432` | The `vector` extension is created on first start |
| `valkey` | `valkey/valkey` 9.2.1 | `127.0.0.1:16379` | Password required. A Redis-compatible cache (not the job queue: that is NATS, ADR-0008) |
| `versitygw` | `versity/versitygw` v1.11.0 | `http://127.0.0.1:18333` | S3-compatible object storage ([ADR-0007](../../docs/adr/0007-object-storage-product.md)); requests must be signed |
| `nats` | `nats` 2.15.3 (alpine) | `nats://127.0.0.1:14222` | Message broker with JetStream ([ADR-0008](../../docs/adr/0008-message-broker.md)); user `rex`, password required. REX's own config in `nats/nats.conf` |
| `otel-collector` | `otel/opentelemetry-collector` 0.166.0 | OTLP gRPC `127.0.0.1:4317`, HTTP `127.0.0.1:4318`, health `127.0.0.1:13133` | Prints a summary of what it receives |

## Rules the stack follows

- **Nothing is reachable beyond this machine.** Every published port is bound to `127.0.0.1`. Change a host port with `REX_*_PORT` in `.env` if it clashes with something you already run.
- **Credentials are generated locally and never committed.** `just dev-env` (run by `just up`) writes random passwords and keys to `.env`, which is git-ignored and readable only by you. It never prints them and never overwrites a value you set. The compose file contains no secret: it reads `${REX_...}` variables and refuses to start if one is missing.
- **Healthchecks everywhere they can run.** Postgres, Valkey, the Versity gateway and NATS have container healthchecks and `just up` waits for them. The collector image has no shell, so `just up` probes its health endpoint from the host instead.
- **Images are pinned by digest** and checked by tests. Update a version by resolving the new digest (`docker buildx imagetools inspect <image>:<tag>`), reading the release notes, and changing both together.
- Services run with `no-new-privileges`, none is privileged, and nothing mounts the Docker socket.

## Why these images

| Image | Licence | Note |
|---|---|---|
| PostgreSQL 18 with pgvector | PostgreSQL licence | Permissive and OSI-approved, but **not on the owner's licence allowlist** (`docs/security/dependency-licenses.md`). It runs as a separate service, not linked into REX. The owner should decide whether to add `PostgreSQL` to the allowlist |
| NATS Server 2.15.3 | Apache-2.0 | The message broker chosen in [ADR-0008](../../docs/adr/0008-message-broker.md) (#5). Redis 8 and Redpanda were ruled out by licence; RabbitMQ, a PostgreSQL queue, Valkey Streams and Kafka were scored lower |
| Valkey 9.2 | BSD-3-Clause | Chosen over Redis: Redis 8 is licensed RSALv2, SSPLv1 or AGPLv3, none of which the policy allows |
| Versity S3 Gateway v1.11.0 | Apache-2.0 | The object storage product chosen in [ADR-0007](../../docs/adr/0007-object-storage-product.md) (#4), so the dev stack runs what production runs. MinIO was ruled out (AGPL-3.0, community repository archived) and SeaweedFS, the earlier stand-in, was replaced because of its 2026 advisory record |
| OpenTelemetry Collector 0.166.0 | Apache-2.0 | |

Valkey is the cache; the issue asked for "Redis". NATS is the broker decided in ADR-0008, run here with REX's own config (never the image default, which opens a cluster port with a fixed route password), no capabilities, a read-only root filesystem, only the client port published and a generated password; production replaces the password with mTLS and per-identity permissions, and the dev stack gets mTLS with #53 (ADR-0008, conditions 1 and 2). The object store is the product decided in ADR-0007, run here with no capabilities, a read-only root filesystem, its admin API on a Unix socket inside the container (by default the gateway serves it on the S3 port) and its web servers off; production adds the remaining conditions of that ADR (#49, #54, #96, #97).

## Verifying it

- `tests/repo/test_dev_stack.py` runs everywhere: credential generation, the `up`/`down` logic with a stand-in `docker`, and the compose file checked by `docker compose config` (localhost-only ports, digests, healthchecks, no secrets in the file, no variable missing from `.env.example`).
- `tests/integration/test_compose_stack.py` starts the real stack on free ports with fresh credentials and checks authentication, an S3 round trip, OTLP ingestion, that no port answers on the machine's network address, and that data survives `just down`. Run it with `REX_STACK_TESTS=1 uv run pytest tests/integration`. CI will run it from #29.
