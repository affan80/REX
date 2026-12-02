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
| `valkey` | `valkey/valkey` 9.2.1 | `127.0.0.1:16379` | Password required. A Redis-compatible cache and queue stand-in |
| `seaweedfs` | `chrislusf/seaweedfs` 4.56 | `http://127.0.0.1:18333` | S3-compatible object storage; requests must be signed |
| `otel-collector` | `otel/opentelemetry-collector` 0.166.0 | OTLP gRPC `127.0.0.1:4317`, HTTP `127.0.0.1:4318`, health `127.0.0.1:13133` | Prints a summary of what it receives |

## Rules the stack follows

- **Nothing is reachable beyond this machine.** Every published port is bound to `127.0.0.1`. Change a host port with `REX_*_PORT` in `.env` if it clashes with something you already run.
- **Credentials are generated locally and never committed.** `just dev-env` (run by `just up`) writes random passwords and keys to `.env`, which is git-ignored and readable only by you. It never prints them and never overwrites a value you set. The compose file contains no secret: it reads `${REX_...}` variables and refuses to start if one is missing.
- **Healthchecks everywhere they can run.** Postgres, Valkey and SeaweedFS have container healthchecks and `just up` waits for them. The collector image has no shell, so `just up` probes its health endpoint from the host instead.
- **Images are pinned by digest** and checked by tests. Update a version by resolving the new digest (`docker buildx imagetools inspect <image>:<tag>`), reading the release notes, and changing both together.
- Services run with `no-new-privileges`, none is privileged, and nothing mounts the Docker socket.

## Why these images

| Image | Licence | Note |
|---|---|---|
| PostgreSQL 18 with pgvector | PostgreSQL licence | Permissive and OSI-approved, but **not on the owner's licence allowlist** (`docs/security/dependency-licenses.md`). It runs as a separate service, not linked into REX. The owner should decide whether to add `PostgreSQL` to the allowlist |
| Valkey 9.2 | BSD-3-Clause | Chosen over Redis: Redis 8 is licensed RSALv2, SSPLv1 or AGPLv3, none of which the policy allows |
| SeaweedFS 4.56 | Apache-2.0 | Chosen over MinIO: MinIO is AGPL-3.0 and its community repository was archived in April 2026 (source only, no maintained images) |
| OpenTelemetry Collector 0.166.0 | Apache-2.0 | |

Valkey and SeaweedFS are stand-ins: the issue asked for "Redis" and "MinIO", and the choice of production object storage (#4) and message broker (#5) is still open.

## Verifying it

- `tests/repo/test_dev_stack.py` runs everywhere: credential generation, the `up`/`down` logic with a stand-in `docker`, and the compose file checked by `docker compose config` (localhost-only ports, digests, healthchecks, no secrets in the file, no variable missing from `.env.example`).
- `tests/integration/test_compose_stack.py` starts the real stack on free ports with fresh credentials and checks authentication, an S3 round trip, OTLP ingestion, that no port answers on the machine's network address, and that data survives `just down`. Run it with `REX_STACK_TESTS=1 uv run pytest tests/integration`. CI will run it from #29.
