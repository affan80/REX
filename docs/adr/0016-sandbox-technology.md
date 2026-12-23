---
# Sandbox technology for hostile-sample execution (issue #6, decided with #54).
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision was last updated
date: 2026-12-20
decision-makers: affan80 (Tier B decision taken by the owner in chat on 2026-12-20: "use docker and make pc images" — the sandbox technology is Docker, the worker images are built in CI. Recorded here verbatim; the owner can reverse it with a superseding ADR.)
issue: "#6"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Run hostile samples in hardened Docker sandboxes with per-run argv isolation; keep gVisor and Firecracker as documented hardening paths

## Context and Problem Statement

Hostile samples (rule 5, rule 6) may only execute inside a sandbox on PC 2 (#54). The open question of
issue #6 was the sandbox technology: plain containers are explicitly **not** considered sufficient by the
threat model by themselves — the options had to be compared with their real isolation strength, licence
compatibility (rule 14) and operability on the 3-PC lab. The implementation needs a decision now, because
the worker runtime (#54) builds its isolation as data and the escape-attempt tests need a concrete runtime
to attack.

## Decision Drivers

* Rule 5: extraction and resource limits — the sandbox must bound CPU, memory, processes and wall-clock time.
* Rule 6: external-target authorization — dynamic-analysis sandboxes are the only place hostile code runs.
* Rule 14: every dependency's licence must be checked against the policy.
* Runs on the 3-PC lab: the owner operates the machines; one person must be able to build, update and
  debug the sandbox without a hypervisor build pipeline.
* The escape-attempt tests (#54) must be runnable in CI, not only on the lab.

## Considered Options

* **Docker with per-run hardening** — `--network none`, `--read-only` rootfs, `--cap-drop ALL`,
  `no-new-privileges`, fixed non-root user, pid/memory/cpu/time limits, noexec tmpfs; the runtime builds
  the argv as data (ADR's implementation: `rex-worker-runtime`).
* **gVisor (`runsc`)** — a user-space kernel in front of the container: strong syscall interception with
  Docker-compatible plumbing.
* **Firecracker microVMs** — a KVM micro-VM per job: the strongest hardware-level isolation.

## Decision Outcome

Chosen option: **"Docker with per-run hardening"**, because the owner decided it on 2026-12-20
("use docker and make pc images"). It satisfies the decision drivers within the lab's operability budget:
the hardening is declarative (every flag asserted by `tests/security/test_worker_sandbox.py`), the images
("PC images") are built, scanned and signed in CI, and no hypervisor stack is needed. gVisor and Firecracker
remain the documented hardening paths: the sandbox contract (the `SandboxSpec` data and the
`SandboxLauncher` protocol) does not name Docker, so a `GvisorLauncher` or `FirecrackerLauncher` can replace
the runtime behind the same interface without touching worker code.

### Consequences

* Good, because the isolation guarantees are asserted by tests in every CI run, not by documentation.
* Good, because the runtime keeps no credentials and no network path into the sandbox.
* Bad, because containers share the host kernel: a kernel 0-day is a live risk that gVisor/Firecracker would
  remove. Mitigation: PC 2 runs nothing else, and the upgrade path is kept real (the launcher protocol).
* Bad, because `--network none` forbids sandbox-side outbound traffic; analyses that need the network wait
  for the PC 3 gateway (#56), which is the intended place for that control anyway.

### Confirmation

* `packages/worker-runtime/tests/test_sandbox.py` and `tests/security/test_worker_sandbox.py` fail CI when a
  hardening flag is dropped or an env value outside the allowlist appears.
* `scripts/hadolint.py` lints the worker Dockerfiles; `containers.yml` builds, Trivy-scans and cosign-signs
  the images.
* The escape-attempt tests run against real Docker (`REX_DOCKER_TESTS=1`) in the quality and integration jobs.

## Pros and Cons of the Options

### Docker with per-run hardening

* Good, because the flags are one argv — auditable as data, testable without the lab.
* Good, because images build in CI today; the whole lab stack already uses Compose.
* Neutral, because seccomp defaults are Docker's; no extra profile is maintained yet.
* Bad, because of the shared-kernel risk above.
* Licence: Apache-2.0 (Moby/Docker Engine; docker.cli). Allowed by docs/security/dependency-licenses.md.
* Security: no credentials in the sandbox env (allowlist built in `build_spec`); no network; no capabilities.

### gVisor (runsc)

* Good, because most syscalls are answered in user space — a much smaller kernel attack surface.
* Good, because it plugs into Docker (`--runtime=runsc`), so the launcher change is one flag.
* Bad, because some syscalls are slower and some tools (ptrace-heavy debuggers, #73–#75) misbehave;
  that would need per-tool verification.
* Licence: Apache-2.0. Allowed by docs/security/dependency-licenses.md.
* Security: strongest user-space isolation; same env/network model as Docker.

### Firecracker microVMs

* Good, because hardware virtualization isolates the kernel itself — the only option with no host-kernel
  sharing.
* Bad, because it needs KVM on PC 2, per-VM images and rootfs management, device passthrough for USB
  tooling, and a second orchestration layer to operate — heavy for a one-person lab.
* Bad, because CI runners (GHA ubuntu) cannot run KVM, so the escape tests could not run in CI as they do now.
* Licence: Apache-2.0. Allowed by docs/security/dependency-licenses.md.
* Security: strongest isolation overall; the choice to revisit when the lab is standing (#97).

## More Information

* Docker security docs (docs.docker.com, "Runtime options with security flags"), checked 2026-12-20.
* gVisor documentation (gvisor.dev, "What is gVisor?"), checked 2026-12-20.
* Firecracker documentation (firecracker-microvm.github.io), checked 2026-12-20.
* Implementation: `packages/worker-runtime` (#54); the escape-attempt tests are the regression contract.
* Follow-up: #56 (gateway), #97 (K3s on the lab) — revisit this ADR when the lab hardware facts (#6's
  original blockers) are available.
