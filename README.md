# REX

**Evidence-first, AI-assisted reverse engineering and security research — designed for untrusted artifacts.**

REX is an open-source platform project for organizing reverse-engineering and security-research workflows around a verifiable evidence trail. Its intended workflow is to ingest an artifact, identify it, run appropriate analysis in isolated workers, preserve outputs as evidence, help researchers interpret that evidence with AI, and produce traceable findings and reports.

> **AI is a helper, never proof. Evidence is proof.**
>
> A model's explanation or agreement is not a security finding by itself. A finding must be supported by evidence that a researcher can inspect.

**Project status: early foundation / active development. REX is not a production-ready analysis platform yet.** See [Implementation status](#implementation-status) before trying to use it.

---

## Contents

- [Why REX](#why-rex)
- [What REX is intended to do](#what-rex-is-intended-to-do)
- [Design principles](#design-principles)
- [Implementation status](#implementation-status)
- [Architecture](#architecture)
- [Technology](#technology)
- [Repository layout](#repository-layout)
- [Development setup](#development-setup)
- [Useful commands](#useful-commands)
- [API and contracts](#api-and-contracts)
- [Testing and CI](#testing-and-ci)
- [Security model and safe handling](#security-model-and-safe-handling)
- [Roadmap](#roadmap)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

---

## Why REX

Reverse engineering and security research often involve many disconnected tools and a large amount of evidence:

- firmware, executables, libraries, mobile application packages, source code and network captures;
- static-analysis, software-composition, malware-triage and reverse-engineering tools;
- dynamic debugging and runtime instrumentation;
- raw tool output, logs, hashes, extracted metadata, analyst notes and screenshots;
- vulnerability references, hypotheses, findings and final reports.

When these are handled in separate environments, it becomes difficult to answer basic questions: Which artifact was analysed? Which exact tool and version produced this result? Has the output changed? Which evidence supports this conclusion? Can another researcher reproduce the work?

REX is being designed to bring those activities into one project-scoped workflow. Its central goal is not simply to run more tools or ask an AI model for an answer. It is to make investigations **traceable, reproducible, reviewable and safer to operate**.

## What REX is intended to do

The following describes the target product workflow. It is an architectural goal, not a claim that every stage is implemented today.

1. **Create a project and define its scope.** Keep artifacts, jobs, notes, evidence, AI context and findings isolated by project.
2. **Ingest an artifact.** Accept supported files such as binaries, firmware, APK/IPA packages, PCAPs and source archives. Treat every upload as untrusted.
3. **Identify and preserve it.** Determine file type from its contents, calculate hashes, retain provenance and store the original without executing it in the API.
4. **Plan analysis.** Select versioned tool adapters and a pipeline appropriate to the artifact type.
5. **Execute in isolation.** Send bounded jobs to disposable workers. Apply resource limits and controlled network access; do not give workers control-plane credentials or evidence-signing keys.
6. **Record evidence.** Preserve raw results, tool identity/version, timestamps, artifact identity and provenance. The trusted control plane is responsible for validating and signing evidence.
7. **Interpret with AI.** Use approved AI provider APIs to help summarize and correlate evidence, generate hypotheses and explain technical results. Redact and classify context before it leaves the trusted environment.
8. **Review findings.** Link each finding to the evidence that supports it. Keep model-generated hypotheses separate from verified conclusions.
9. **Produce reports.** Generate reports that connect conclusions to source evidence and preserve enough context for review.

### Intended artifact and analysis coverage

The planned platform is intended to support multiple research domains through adapters rather than embedding every tool directly into the API.

| Area | Intended examples | Current status |
|---|---|---|
| Executables and binaries | File identification, metadata, static analysis, reverse engineering | Planned |
| Firmware | Firmware metadata, filesystem and archive inspection, component discovery | Planned |
| Android / iOS packages | APK/IPA inspection and application analysis | Planned |
| Network captures | PCAP inspection, TShark and Zeek workflows | Planned |
| Source code and dependencies | SAST, dependency analysis, SBOM and vulnerability correlation | Planned as REX workflows; repository supply-chain checks already exist |
| Dynamic analysis | Debuggers, instrumentation and controlled runtime analysis | Planned |
| AI-assisted interpretation | Multi-model analysis, evidence summaries and hypotheses | Planned |
| Findings and reports | Evidence-linked findings, timelines and exportable reports | Planned |

Tools such as YARA, Syft, Grype, Semgrep, Trivy, Binwalk, TShark, Zeek, radare2, Ghidra, JADX, Apktool, Frida, GDB and LLDB appear in the architecture and roadmap as intended integrations. **They are not currently available as working REX analysis adapters.**

---

## Design principles

### Evidence before conclusions

- Every finding must refer to inspectable evidence.
- AI output is advisory. It cannot independently create, approve or validate a finding.
- Record artifact hashes, provenance and tool context so results can be checked.
- Preserve the difference between raw tool output, analyst interpretation and AI-generated hypotheses.

### Treat inputs as hostile

- Uploaded artifacts, extracted files, tool output and imported documents are untrusted data.
- The API must not parse or execute hostile artifacts; that work belongs in isolated workers.
- Archive extraction and analysis jobs need explicit size, depth, time and resource limits.
- Tool output must never become an instruction to an AI agent or an execution command.

### Isolation by project and trust boundary

- Project data, storage namespaces, caches and AI context must not cross project boundaries.
- Authorization is deny-by-default and checked for each project and operation.
- Workers are a separate, less-trusted execution zone.
- Worker egress is intended to pass through a dedicated security gateway.

### Secure and reproducible engineering

- Use vetted cryptographic libraries rather than custom cryptography.
- Keep signing keys in the trusted control plane.
- Use official AI provider APIs, with data classification and redaction before sending context.
- Pin dependencies and container images, commit lockfiles, scan dependencies and generate software bills of materials.
- Prefer bounded, observable and testable services.

The repository's reconstructed hard rules are documented in [CLAUDE.md](CLAUDE.md). That file explicitly says its wording is awaiting owner review; the architecture, threat model and contribution rules provide the surrounding project context.

---

## Implementation status

REX is currently in its **foundation stage**. The repository contains real engineering infrastructure and a small reference API, but most of the end-user product workflow is still on the roadmap.

Status labels used here:

- **Implemented** — tracked code exists and is exercised by tests or CI.
- **Partial / reference** — a working baseline exists, but it is not yet a complete product capability.
- **Scaffold only** — the directory or placeholder exists, but the feature is not implemented.
- **Planned** — described in architecture, ADRs or issues; implementation is still outstanding.

### Implemented foundation

| Component | What exists today |
|---|---|
| Monorepo and toolchain | uv and pnpm workspaces, pinned tool versions, lockfiles, just task runner and workspace-generation tooling |
| Python service baseline | rex-service-kit: FastAPI app factory, request IDs, request limits/timeouts, standard API errors, health/readiness checks, project-scope helper, pagination and idempotency interface |
| Reference API | services/api: a project-scoped notes example with create/read/keyset-paginated list routes, typed models and database readiness |
| Safe authorization default | The API's default authorizer denies every project request. A real identity and authorization integration is not yet wired in |
| Database migrations | SQL migration runner with per-context histories, checksums, advisory locking, transaction timeouts and migration tests |
| Shared contracts | JSON Schema is the source of truth; generated Python and TypeScript representations and valid/invalid examples are checked |
| API contract | OpenAPI 3.1 document generated from the reference FastAPI service, with API versioning and breaking-change checks |
| TypeScript SDK | Generated API methods/types and a hand-written fetch client with HTTPS defaults, redirect refusal, timeouts, request IDs and cursor pagination |
| Shared configuration | Typed REX_* settings, structured logging and secret-pattern redaction for logs |
| Local development dependencies | Docker Compose stack for PostgreSQL with pgvector, Valkey, Versity S3 Gateway, NATS JetStream, OpenTelemetry Collector, Prometheus, Grafana and Loki |
| Repository automation | CI, Python and TypeScript quality gates, repository guards, secret scanning, dependency scanning, dependency review, SBOM generation and OpenSSF Scorecard workflow |
| Developer tooling | Pinned-tool bootstrap, service/package scaffolder, contract/OpenAPI/SDK generators, migration checks and policy scripts |
| Documentation and governance | Architecture diagrams, ADRs, threat model, engineering standards, contribution rules, security policy and issue/PR templates |

The reference API currently exposes notes, streamed artifact upload and signed-evidence listing; it is not yet a complete investigation API. Its project-scoped database example uses PostgreSQL row-level security. The default DenyAll authorizer means project routes return a forbidden response until a real authorizer is explicitly supplied.

The TypeScript SDK currently targets the existing API contract. It is not a full client for the future REX platform.

### Scaffolded or not yet implemented

The repository is past its placeholder stage: most areas contain working, tested code and the remaining gaps are product capabilities, not missing foundations. Per-area status:

| Area | Repository path | Current state |
|---|---|---|
| Web application | apps/web | Implemented: Next.js Intelligence Workstation with OIDC login (PKCE), dark/light theme, streamed artifact upload and a read-only evidence explorer; Playwright + axe coverage |
| AI gateway | services/ai-gateway | Partial: classification, redaction, delimiting and per-project budgets are implemented and tested; no real provider connector yet |
| Scheduler | services/scheduler | Partial: versioned pipelines, permit issuance, dispatch and the analysis runner are implemented; no production daemon loop |
| Integration service | services/integration-service | Partial: PC3-gated outbound dispatch with deny-before-send errors; config persistence and transports are still dev-grade |
| Analysis workers | workers/analysis | Implemented: sandboxed identify, archive extraction with ADR-0017 limits and yara/syft tool parsing |
| Dynamic workers | workers/dynamic | Planned: tracked by the P5 roadmap (#367) |
| Reverse-engineering workers | workers/reverse-engineering | Planned: tracked by the P5 roadmap (#364) |
| Validation workers | workers/validation | Partial: scope parsing, gateway-gated runs and signed outcomes are implemented; no container image yet |
| Python SDK | packages/python-sdk | Partial: contract-conformant client covering the notes surface; artifacts/evidence methods are outstanding (#387) |
| CLI | packages/cli | Partial: Go CLI with streamed upload, evidence listing, redaction and contract pinning |
| Plugin SDK | packages/plugin-sdk | Partial: manifest validation, license policy and permit-bound run authorization; no plugin loader yet |
| Tool adapters | packages/tool-adapters | Scaffold only: versioned adapter contract with 15 declared tool stubs (#361) |
| K3s and three-PC deployment | infrastructure/k3s, infrastructure/pc1-control-plane, infrastructure/pc2-workers, infrastructure/pc3-security-gateway | Implemented manifests, network policies and install scripts guarded by tests; an actual lab deployment is still outstanding (#389) |

### Major product capabilities still outstanding

- Artifact library metadata, quarantine lifecycle states and the artifact list/download API.
- The remaining worker kinds (dynamic, reverse-engineering) and their analysis pipelines.
- Durable job state, worker registration and health, and the PC 3 egress transport.
- Evidence export, retention controls and the provenance viewer.
- Versioned analysis-tool adapters with real tool execution (#361).
- Real AI provider connectors, AI Council wiring, project memory execution and search.
- Evidence-linked findings workflow, report generation and investigation views.
- API-side identity federation (Keycloak), production authorization wiring and service mTLS.
- Web screens beyond upload/evidence, plugin loading, and external integrations.
- An actual three-PC K3s deployment, k3s-level alerting and verified backup/restore drills.

**Do not use the current repository as a production malware-analysis environment.** The sandbox, permit enforcement, evidence signing and PC 3 gateway controls are implemented and regression-tested in this repository, but they are not yet deployed as the operational three-machine lab described in [docs/architecture/overview.md](docs/architecture/overview.md); production identity, key management and the deployment itself are tracked by the P1/P3/P11 roadmap epics (#326, #328, #336).

---

## Architecture

The target deployment separates REX into three trust zones. This is the intended lab topology; the current repository does not yet deploy the complete topology.

### PC 1 — Control plane (trusted)

Intended responsibilities:

- Web application and versioned API.
- Identity, project authorization and policy decisions.
- Scheduler and AI gateway.
- Database, object storage and job/event coordination.
- Evidence validation, hashing, signing and durable records.
- Signing keys remain inside this trusted zone.

### PC 2 — Analysis workers (untrusted execution)

Intended responsibilities:

- Static analysis, reverse engineering, dynamic analysis and validation workers.
- Disposable or strongly isolated execution environments.
- Per-job access to only the required artifact and inputs.
- Bounded CPU, memory, process, disk and wall-clock usage.
- No control-plane credentials and no evidence-signing keys.
- No direct unrestricted internet access.

The final sandbox technology remains an architecture decision and must not be assumed from the diagrams.

### PC 3 — Security gateway

Intended responsibilities:

- Enforce worker network destinations, protocols and traffic budgets.
- Prevent workers from bypassing the approved egress path.
- Block access to internal, private and otherwise disallowed destinations.
- Support only externally authorized validation traffic.

The final VPN role and gateway deployment are still open implementation work.

### Logical flow

~~~text
Researcher
    |
    v
Web application / CLI / SDK
    |
    v
PC 1 — Control plane
    |-- API and project authorization
    |-- PostgreSQL / object storage / job coordination
    |-- Scheduler and AI gateway
    |-- Evidence validation and signing
    |
    | bounded job + short-lived authorization
    v
PC 2 — Isolated workers
    |-- Static analysis
    |-- Reverse engineering
    |-- Dynamic analysis
    |-- Validation
    |
    | raw, untrusted results
    v
PC 1 — Evidence service
    |
    v
Evidence-linked findings, analyst review and reports

PC 2 network egress ---> PC 3 security gateway ---> explicitly allowed destinations
~~~

### Important trust-boundary rule

Workers return untrusted results. The trusted control plane must validate the job context, re-check artifact identity, and create the authoritative evidence record. A worker's output or an AI model's response is never trusted merely because it came from an internal component.

See the full [C4 architecture overview](docs/architecture/overview.md) and [security threat model](docs/security/threat-model.md).

---

## Technology

The current repository pins its development toolchain in [.tool-versions](.tool-versions).

| Layer | Current choice |
|---|---|
| Python | 3.15.2 |
| Python workspace / dependency management | uv 0.13.12 |
| TypeScript runtime | Node.js 26.14.0 |
| JavaScript workspace / package manager | pnpm 12.25.1 |
| Task runner | just 1.59.0 |
| Python API | FastAPI, Pydantic, SQLAlchemy async, asyncpg, Uvicorn |
| Shared API contracts | JSON Schema 2020-12, generated Python and TypeScript |
| API specification | OpenAPI 3.1 |
| TypeScript SDK | TypeScript and native fetch |
| Database | PostgreSQL 18 with pgvector in the local development stack |
| Local cache | Valkey |
| Local object storage | Versity S3 Gateway |
| Local messaging | NATS JetStream |
| Telemetry collection | OpenTelemetry Collector |
| Containers | Docker Compose for local development; K3s is planned for the lab |
| CI and security automation | GitHub Actions, Ruff, mypy, oxlint, gitleaks, osv-scanner, Syft, OpenSSF Scorecard |

The local Compose stack is for development only. It is not the production deployment architecture. See [infrastructure/compose](infrastructure/compose/README.md).

---

## Repository layout

This is a monorepo. Shared contracts and utilities belong in packages; services and workers must not import each other's private implementation.

~~~text
REX/
├── apps/
│   └── web/                       # Planned Next.js web application
├── services/
│   ├── api/                       # Implemented reference FastAPI service
│   ├── ai-gateway/                # Planned
│   ├── integration-service/       # Planned
│   └── scheduler/                 # Planned
├── workers/
│   ├── analysis/                  # Planned
│   ├── dynamic/                   # Planned
│   ├── reverse-engineering/       # Planned
│   └── validation/                # Planned
├── packages/
│   ├── contracts/                 # Implemented shared schemas and generated types
│   ├── migrations/                # Implemented SQL migration runner
│   ├── service-kit/               # Implemented Python service baseline
│   ├── shared-config/             # Implemented settings and logging
│   ├── typescript-sdk/             # Implemented API client
│   ├── python-sdk/                # Planned
│   ├── cli/                       # Planned
│   ├── plugin-sdk/                # Planned
│   └── tool-adapters/             # Planned
├── database/
│   ├── migrations/                # Per-context SQL migrations
│   ├── schemas/
│   └── seed/
├── infrastructure/
│   ├── compose/                   # Local development dependencies
│   ├── k3s/                       # Planned lab deployment
│   ├── pc1-control-plane/          # Planned
│   ├── pc2-workers/                # Planned
│   ├── pc3-security-gateway/       # Planned
│   ├── monitoring/                 # Planned
│   └── backup-recovery/            # Planned
├── docs/
│   ├── adr/                       # Architecture decision records
│   ├── api/                       # OpenAPI contract and API conventions
│   ├── architecture/              # Architecture and engineering standards
│   ├── security/                  # Threat model and security policies
│   └── superpowers/                # Product specs and build plans
├── scripts/                       # Repository, generation and developer tooling
├── tests/
│   ├── contract/
│   ├── integration/
│   ├── repo/
│   └── security/
├── .github/
│   └── workflows/                 # CI, dependency audit, SBOM, Scorecard
├── CLAUDE.md
├── CONTRIBUTING.md
├── justfile
├── package.json
├── pyproject.toml
└── uv.lock / pnpm-lock.yaml
~~~

Some directories in this tree are intentionally empty placeholders. See [Implementation status](#implementation-status) before assuming a directory contains a working component.

---

## Development setup

### Requirements

- macOS or Linux (the bootstrap script supports arm64 and x64).
- Git.
- Docker Engine with the Docker Compose plugin, if you want to run the local dependency stack.
- Python 3.10 or newer available as python3 for the bootstrap entry point.
- Network access to download the pinned toolchain and dependencies.

The project pins Python, Node.js, pnpm, uv and just. Do not substitute arbitrary versions when reporting a reproducible setup.

### 1. Clone the repository

~~~bash
git clone https://github.com/affan80/REX.git
cd REX
~~~

The default integration branch is dev.

### 2. Bootstrap the pinned tools and install dependencies

The bootstrapper installs checksum-verified tools into a per-user cache. It does not require sudo and does not modify the shell profile.

~~~bash
python3 scripts/bootstrap_tools.py run -- just setup
~~~

This checks the pinned versions and installs Python and JavaScript dependencies from the committed lockfiles. A stale lockfile is treated as an error rather than silently rewritten.

### 3. Start the local development dependencies (optional)

~~~bash
just dev-env
just up
~~~

The local stack includes:

- PostgreSQL 18 with pgvector;
- Valkey;
- Versity S3 Gateway;
- NATS with JetStream;
- OpenTelemetry Collector.

All published ports bind to 127.0.0.1. Credentials are generated locally into the git-ignored .env file and are not printed by the helper. The stack is for local development, not production.

### 4. Apply database migrations

~~~bash
just migrate
just migrate status
~~~

The migration runner applies migrations by bounded context. The checked-in API context carries nine migrations: notes, append-only audit, project memory, evidence, findings, least-privilege grants, single-use permit enforcement, audit integrity and index maintenance. See [database/README.md](database/README.md).

### 5. Run the checks

~~~bash
just lint
just typecheck
just test
just guards
~~~

The commands are described below. Some integration tests start real local containers and download pinned scanning tools; read the test and CI configuration before enabling network/stack-dependent tests manually.

### Running the reference API

The reference API is a service template and contract source, not a ready-to-use REX product server. It needs a PostgreSQL role configured for the migration and runtime permissions. More importantly, it intentionally defaults to a deny-all project authorizer until identity and authorization are implemented and explicitly injected.

See [services/api/README.md](services/api/README.md) for the service-specific run instructions and [docs/api/README.md](docs/api/README.md) for its current API contract.

---

## Useful commands

Run just to list all available recipes.

| Command | Purpose |
|---|---|
| just doctor | Check installed tools against .tool-versions |
| just setup | Install all workspace dependencies from lockfiles |
| just lint | Run Python and TypeScript lint/format checks |
| just typecheck | Run Python and TypeScript type checks |
| just test | Run Python and TypeScript test suites |
| just guards | Check repository policy, generated files, migrations, docs, licences and workflow policy |
| just hooks | Install pre-commit, commit-message and pre-push hooks |
| just hooks-run | Run all configured pre-commit hooks on every tracked file |
| just dev-env | Generate local development credentials in .env |
| just up | Start the local dependency stack and wait for health |
| just down | Stop the local stack while preserving data |
| just reset | Stop the local stack and delete its data volumes |
| just migrate | Apply pending database migrations |
| just openapi | Regenerate the OpenAPI document from the reference API |
| just sdk | Regenerate TypeScript SDK methods and types |
| just contracts | Regenerate Python and TypeScript contract types |
| just audit | Scan locked dependencies for known vulnerabilities |
| just sbom | Generate a CycloneDX package SBOM |

Do not run just reset unless you intend to delete local development data.

---

## API and contracts

The current public API contract is [OpenAPI 3.1](docs/api/openapi.json), generated from the reference FastAPI service.

Current routes:

| Route | Purpose |
|---|---|
| GET /healthz | Process health |
| GET /readyz | Dependency readiness |
| GET /openapi.json | Generated API specification |
| POST /v1/projects/{project_id}/notes | Create a project-scoped note |
| GET /v1/projects/{project_id}/notes | List notes using cursor pagination |
| GET /v1/projects/{project_id}/notes/{note_id} | Read a note |
| POST /v1/projects/{project_id}/artifacts | Stream an artifact upload (2 GiB cap) |
| GET /v1/projects/{project_id}/evidence | List signed evidence records |

This is intentionally a small API surface. It does not yet expose analysis jobs, findings, AI Council or report endpoints.

The contracts package uses JSON Schema 2020-12 as its source of truth. Generated Python and TypeScript types are committed and checked; do not edit generated files manually.

- [API conventions and versioning](docs/api/README.md)
- [Contract package](packages/contracts/README.md)
- [TypeScript SDK](packages/typescript-sdk/README.md)
- [Database and migration conventions](database/README.md)

---

## Testing and CI

Tests are organized by what they protect:

| Test area | Focus |
|---|---|
| tests/repo/ | Repository tooling, policy scripts, workspace layout, generation, CI logic and developer environment |
| tests/contract/ | JSON Schema examples and OpenAPI contract consistency |
| tests/integration/ | Real local development stack and PostgreSQL readiness |
| tests/security/ | Implemented security controls such as logging redaction, project isolation, dependency scanning and secret scanning |
| Package/service-local tests | Behaviour of the migration runner, service kit, shared config, API and TypeScript SDK |

The current CI workflow runs repository guards, dependency and secret scans, Python quality checks and TypeScript quality checks when relevant paths change. The latest successful run is visible in [GitHub Actions](https://github.com/affan80/REX/actions).

Additional CI work remains open, including broader end-to-end/performance coverage, lab-specific security tests, container release/signing and the full production deployment pipeline. A passing current CI run means the implemented repository checks passed; it does **not** mean the future REX product capabilities have been validated.

---

## Security model and safe handling

REX is intended to handle potentially hostile files. Until the isolated worker and gateway architecture is implemented and reviewed, do not treat this repository as a safe malware-analysis environment.

### Never put samples in this public repository

- Do not commit malware, unknown binaries, firmware samples, PCAPs from real targets, archives or other untrusted artifacts.
- Do not use Git LFS for samples or binaries.
- Do not execute, unpack or inspect unknown samples on your everyday host machine.
- The project contribution rules describe an external, isolated sample-storage convention. Follow [CONTRIBUTING.md](CONTRIBUTING.md) and the threat model; do not copy sample data into the repository.
- Test fixtures that resemble secrets or binaries must be generated at test time in temporary directories.

### Protect credentials and user data

- Never commit real credentials, private keys, certificates or .env files.
- .env.example contains variable names only. Local values belong in the git-ignored .env.
- Do not include secrets or artifact contents in logs, prompts, issues or pull requests.
- Do not send sensitive or unclassified artifacts to AI providers.
- Do not point tools at external systems unless you have explicit authorization and the relevant REX safeguards are implemented.

### Current security posture

The security review in [docs/security/security-review.md](docs/security/security-review.md) records the source-level findings, verified repository controls, open architectural blockers and development-stage risk disposition. The review does not certify REX as production-ready.

The repository has implemented security tests and CI guardrails, but these do not provide the missing runtime trust boundaries. In particular, the worker sandbox, PC 3 network gateway, execution-permit enforcement, authoritative evidence-signing lifecycle and AI gateway remain unimplemented. Do not use REX as a production malware-analysis environment or process hostile artifacts, customer data or external targets until the relevant controls are implemented and independently validated.

A green `CI passed` result verifies the configured repository checks for that commit. It does **not** validate an unimplemented sandbox, worker isolation, network gateway, permit protocol, evidence-signing workflow or AI boundary. The threat model's rule-to-test matrix is a planned coverage map; the docs guard checks its structure and references, not whether every referenced test exists or proves the intended mitigation.

### Security reporting

Please do not disclose vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md) for private vulnerability reporting.

Relevant security documentation:

- [Security review and triage register](docs/security/security-review.md)
- [Threat model](docs/security/threat-model.md)
- [Dependency licence policy](docs/security/dependency-licenses.md)
- [Dependency scanning](docs/security/dependency-scanning.md)
- [Secret scanning](docs/security/secret-scanning.md)

---

## Roadmap

The issue tracker is the source of truth for current work and dependencies. The high-level phases are:

| Phase | Focus | High-level outcome |
|---|---|---|
| 0 — Foundation | Repository, toolchain, contracts, service baseline, CI and governance | A reliable engineering foundation |
| 1 — Trust and data | Identity, authorization, isolation, storage, permits, evidence and gateway foundations | Secure data and execution boundaries |
| 2 — Analysis | Ingestion, identification, workers, adapters and the first end-to-end workflow | Artifact-to-evidence walking skeleton |
| 3 — Intelligence | AI gateway, AI Council, project memory, findings and reports | Evidence-assisted analysis |
| 4 — Interfaces | Web app, CLI, SDKs, plugins and integrations | Researcher-facing interfaces |
| 5 — Validation and release | Lab deployment, security review, backups, recovery, release and operational readiness | A reviewed and deployable platform |

The phases are dependent. For example, real artifact analysis depends on the worker sandbox and artifact ingestion; AI-assisted findings depend on evidence and the AI gateway; production deployment depends on lab validation, security review and operational recovery.

Useful tracking links:

- [Build dependency map — issue #111](https://github.com/affan80/REX/issues/111)
- [Phase 0 — foundation](https://github.com/affan80/REX/issues/105)
- [Phase 1 — trust and data](https://github.com/affan80/REX/issues/106)
- [Phase 2 — analysis and walking skeleton](https://github.com/affan80/REX/issues/107)
- [Phase 3 — intelligence](https://github.com/affan80/REX/issues/108)
- [Phase 4 — interfaces](https://github.com/affan80/REX/issues/109)
- [Phase 5 — validation, deployment and release](https://github.com/affan80/REX/issues/110)
- [All open issues](https://github.com/affan80/REX/issues)

### Architecture decisions

Important choices are recorded in [Architecture Decision Records](docs/adr/README.md). The security- and lab-dependent decisions are accepted ADRs: identity provider Keycloak (ADR-0013, accepted), sandbox hardened Docker (ADR-0016, accepted), PC 3 VPN role (ADR-0018, accepted), external-target authorization proof (ADR-0019, accepted), lab K3s topology (ADR-0020, accepted), backup destination (ADR-0021, accepted), recovery objectives (ADR-0022, accepted) and the commercial/open-source split (ADR-0023, accepted). The one decision recorded under the owner's standing instruction — AI data classification and redaction (ADR-0012) — remains explicitly marked *ratification pending* in the [decision register](docs/architecture/decision-register.md). Do not infer a decision from an architecture diagram; check the corresponding ADR and decision register.

---

## Documentation

| Document | What it covers |
|---|---|
| [Architecture overview](docs/architecture/overview.md) | System context, target containers, three-machine trust boundaries and component responsibilities |
| [Engineering standards](docs/architecture/engineering-standards.md) | Coding, scalability, performance, security and testing expectations |
| [Service conventions](docs/architecture/service-conventions.md) | How services, workers and packages are structured |
| [Architecture decisions](docs/adr/README.md) | ADR index, status and decision process |
| [Decision register](docs/architecture/decision-register.md) | Security/privacy decisions awaiting owner ratification |
| [Threat model](docs/security/threat-model.md) | Trust-boundary threats, hard rules, mitigations and test plan |
| [Security review](docs/security/security-review.md) | Current source-level findings, verified controls, open blockers and risk disposition |
| [API documentation](docs/api/README.md) | OpenAPI contract, errors, pagination and compatibility |
| [Database guide](database/README.md) | Migration ownership, checksums, timeouts and expand/contract changes |
| [Infrastructure guide](infrastructure/README.md) | Deployment and operations layout |
| [Local Compose stack](infrastructure/compose/README.md) | Development-only dependencies and local safety constraints |
| [Contributing guide](CONTRIBUTING.md) | Branches, planning, testing, PRs, samples and dependency policy |
| [Security policy](SECURITY.md) | How to report vulnerabilities |

---

## Contributing

REX follows an issue-first, one-issue/one-branch/one-PR workflow.

1. Read [CONTRIBUTING.md](CONTRIBUTING.md), [CLAUDE.md](CLAUDE.md) and the relevant ADRs.
2. Check issue dependencies before starting work.
3. Plan the change and post the plan on the issue before implementation.
4. For security-sensitive work (authentication, authorization, cryptography, sandboxing, network enforcement or exploit validation), obtain the owner's approval before coding.
5. Write tests first, especially regression tests for security changes.
6. Open a pull request into dev; follow the repository's Conventional Commit and evidence requirements.
7. Do not merge your own pull request. Close the issue only when all acceptance criteria are met.

For the exact development workflow, commands, hooks and review requirements, use [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

REX is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution information.
