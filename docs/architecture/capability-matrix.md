# REX capability matrix

Source-backed inventory of the REX platform on branch `dev`. Produced for the
P0 implementation audit (#338, epic #325). Every row classifies a material
capability and cites the source files and tests that prove (or disprove) the
claim. A closed historical issue is not proof of completeness; only cited
source plus cited tests count as evidence.

Frontend capabilities are audited separately, with the same evidence
discipline, in `docs/ui/frontend-capability-matrix.md` (issue #304). This
document covers the full platform and defers UI detail to that file.

## Method

- Evidence paths are repository-relative and verified by
  `tests/repo/test_capability_matrix.py`, which fails when a cited path
  disappears or a row loses its classification or caveats.
- Classifications use the closed set defined below; anything not yet proven
  by tests must be downgraded, not assumed.
- `Test evidence` cites the tests that exercise real behavior. Source-level
  or structural guards are cited as guards; live-Postgres/Docker legs
  (`REX_STACK_TESTS=1`, `REX_DOCKER_TESTS=1`) are noted in caveats.
- P0 itself (#338 audit, #339 documentation reconciliation, #340
  traceability register) is the process that produced this matrix and is
  therefore not a row set of its own.

## Classification definitions

- **implemented** — real behavior exists and tests exercise it (locally or in CI).
- **partial** — real behavior exists with a stated, material gap (missing deployment surface, dev-only backend, or incomplete API surface).
- **scaffolded** — structure/contracts/SQL exist, but the capability does not yet perform its function.
- **planned** — designed and specified, but no code performs the function yet.
- **absent** — nothing on disk for this capability; tracked on a roadmap issue.

## Capability matrix

### P1 — Identity, authorization and project governance (epic #326)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Deny-by-default HTTP authorization | implemented | `services/api/src/rex_api/authorization.py`, `services/api/src/rex_api/main.py` | `tests/security/test_deny_by_default.py`, `tests/contract/test_authz_contract.py`, `tests/integration/test_authz_conformance.py` | Production injects `DenyAll`; the wired authorizer is a dev bearer-token stand-in. Real identity lands with #341/#342. |
| Policy decision table (ADR-0009) | implemented | `packages/service-kit/src/rex_service_kit/policy.py` | `tests/security/test_policy_conformance.py`, `tests/security/test_authz.py` | Engine is complete and deny-first, but is not yet the HTTP enforcement point (#342). |
| Postgres FORCE RLS project isolation | implemented | `database/migrations/api/0001_notes.up.sql`, `packages/service-kit/src/rex_service_kit/db.py`, `services/api/src/rex_api/app.py` | `tests/security/test_project_isolation.py`, `services/api/tests/test_startup_guard.py` | Live leg requires `REX_STACK_TESTS=1`; startup guard refuses superuser/BYPASSRLS roles. |
| Browser OIDC login (Auth Code + PKCE) | implemented | `apps/web/src/lib/oidc.ts`, `apps/web/src/app/api/auth/callback/route.ts` | `apps/web/test/oidc.test.ts`, `apps/web/e2e/fake-idp.ts` | Browser-side flow only; the API does not validate Keycloak-issued identity yet (#341). |
| Project CRUD and lifecycle API | implemented | `services/api/src/rex_api/projects.py`, `database/migrations/api/0010_projects.up.sql` | `services/api/tests/test_projects.py`, `tests/security/test_projects_authz.py` | Archive-only lifecycle (no delete, no restore); owner-subject role gate until #343 adds membership rows; directory enumeration follows the authorizer's visibility set under FORCE RLS. |
| Membership, roles and invitations | implemented | `services/api/src/rex_api/memberships.py`, `database/migrations/api/0011_memberships.up.sql`, `packages/service-kit/src/rex_service_kit/policy.py` | `services/api/tests/test_membership.py`, `tests/security/test_membership_authz.py`, `tests/security/test_policy_conformance.py` | Roles are the policy table's per-project vocabulary; the owner role moves only by transfer; the dev authorizer re-reads membership rows per request (immediate revocation); invitations are single-use, expiring, identity-bound. |
| Service identities, mTLS, credential rotation | partial | `tests/security/test_mtls.py` | `tests/security/test_mtls.py` | Handshake semantics proven against an ephemeral CA (ADR-0014); no cert issuance/rotation wiring in `infrastructure/k3s/` yet (#344). |

### P2 — Projects, artifact lifecycle and research workspaces (epic #327)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Streamed artifact upload (2 GiB cap, stream SHA-256) | implemented | `services/api/src/rex_api/artifacts.py`, `packages/service-kit/src/rex_service_kit/ingestion.py` | `tests/security/test_upload_streaming.py`, `tests/security/test_ingestion.py`, `tests/performance/test_upload_baseline.py` | Per-project upload-slot budget (429) and disk-spooled body; route exists only when broker+storage are wired. |
| Artifact library metadata, listing, detail API | absent | — | — | Only upload + evidence read exist; no artifact metadata table or list endpoint (#346). |
| Quarantine vs outputs storage separation | partial | `packages/service-kit/src/rex_service_kit/storage.py`, `packages/service-kit/src/rex_service_kit/isolation.py` | `tests/security/test_storage.py`, `tests/security/test_isolation.py` | Bucket separation and presigned-URL caps proven; quarantine lifecycle states not implemented (#347). |
| Content identification (bytes beat names) | implemented | `workers/analysis/src/rex_analysis_worker/identify.py` | `tests/security/test_content_identification.py` | Magic-byte table v1, runs inside the sandbox behind a permit. |
| Enrichment of artifact metadata | absent | — | — | Depends on #347 and isolated parsing (#348). |
| Researcher workspace (original/working copies, collections) | absent | — | — | Tracked by #349; also blocks UI issue #309. |

### P3 — Safe extraction, permits and distributed workers (epic #328)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Job dispatch envelopes and broker idempotency | implemented | `packages/contracts/schemas/events/event-envelope.schema.json`, `services/scheduler/src/rex_scheduler/scheduler.py`, `packages/service-kit/src/rex_service_kit/broker.py` | `tests/security/test_job_queue.py`, `tests/security/test_nats_subject_authz.py` | JetStream dedupe (`Nats-Msg-Id`, `MaxDeliver=1`) proven; durable job-state table absent (#350). |
| Stream/consumer declarations applied to NATS | partial | `packages/service-kit/src/rex_service_kit/streams.py`, `packages/service-kit/src/rex_service_kit/nats_broker.py` | `tests/security/test_job_queue.py` | Declarations exist as data with no applier; broker auto-create diverges from per-kind stream declarations (#350/#369 scope). |
| Worker registration, health and scheduling | absent | — | — | Workers are launched by the runner; no registry or heartbeats (#351). |
| Sandbox isolation for untrusted analysis | implemented | `packages/worker-runtime/src/rex_worker_runtime/sandbox.py`, `packages/worker-runtime/src/rex_worker_runtime/launcher.py` | `tests/security/test_worker_sandbox.py`, `tests/security/test_sandbox_output_ownership.py` | Hardened Docker per ADR-0016; escape-matrix leg requires `REX_DOCKER_TESTS=1`; gVisor/Firecracker remain documented hardening paths (#352). |
| Execution permits (PASETO v4.public, single-use) | implemented | `packages/service-kit/src/rex_service_kit/permits.py`, `database/migrations/api/0007_permit_jti_unique.up.sql` | `tests/security/test_permits.py`, `tests/security/test_permit_token_layer.py`, `tests/security/test_scheduler_replay.py` | Replay/single-use proven (UNIQUE `permit_jti` + per-(project, sha256) dedupe); binding policy boundary per #353. |
| PC3 egress enforcement and budgets | partial | `packages/service-kit/src/rex_service_kit/gateway.py`, `packages/service-kit/src/rex_service_kit/egress_pinning.py`, `infrastructure/pc3-security-gateway/install-agent.sh` | `tests/security/test_pc3_gateway.py`, `tests/security/test_gateway_budget_ledger.py`, `tests/security/test_egress_pinning.py` | Control-plane decision logic, signed TargetScope proofs and DNS-rebinding refusals proven; the actual egress transport that calls `pin_destination` is not built and the budget ledger needs a durable Postgres backend (#354). |
| Worker result ingestion and cleanup | partial | `packages/service-kit/src/rex_service_kit/outbox.py`, `packages/service-kit/src/rex_service_kit/ingestion.py` | `tests/security/test_job_queue.py`, `tests/security/test_ingestion.py` | Outbox relay protocol exists but `OutboxStore` has no Postgres implementation; results flow via broker in the walking skeleton (#355). |

### P4 — Cryptographic evidence and provenance (epic #329)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Canonical evidence schema and provenance envelope | implemented | `packages/service-kit/src/rex_service_kit/evidence.py`, `database/migrations/api/0004_evidence.up.sql` | `tests/security/test_evidence.py`, `tests/security/test_audit_integrity.py` | Ed25519, kid-pinned signer bundles v1, RLS + append-only storage (#356). |
| Trusted signer lifecycle and key management | partial | `packages/service-kit/src/rex_service_kit/evidence.py` | `tests/security/test_evidence.py`, `tests/security/test_audit_integrity.py` | Key-epoch bundles and binding proven; distribution/rotation per ADR-0025 is policy, not service code (#357). |
| Append-only persistence and independent verification | implemented | `database/migrations/api/0002_audit.up.sql`, `database/migrations/api/0008_audit_integrity.up.sql` | `tests/security/test_audit_integrity.py`, `tests/repo/test_audit_integrity_live.py`, `tests/security/test_audit.py` | TRUNCATE guard, `rex_auditor` read-only role, tamper rejection; live leg on CI Postgres (#359). |
| Evidence read API and audit | implemented | `services/api/src/rex_api/artifacts.py` | `tests/repo/test_artifacts_authz.py`, `services/api/tests/test_evidence_authz.py` | Oldest-last ordering, read audited in-transaction; deny paths proven without DB. |
| Client-side signature verification | implemented | `services/api/src/rex_api/artifacts.py` | `tests/security/test_evidence.py` | Verification helper exists for CLI/SDK use; no UI verifier — UI shows presence, never claims verified (#360, #312). |
| Provenance viewer, export and retention controls | absent | — | — | Blocked on the read/export surface; tracked by #360. |

### P5 — Tool adapters and analysis pipelines (epic #330)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Versioned tool-adapter contract | implemented | `packages/tool-adapters/src/rex_tool_adapters/__init__.py` | `packages/tool-adapters/tests/test_adapter_layer.py` | Protocol, limits (depth/count/bytes/ratio/timeout) and result hashing defined (#361). |
| Concrete tool adapters | scaffolded | `packages/tool-adapters/src/rex_tool_adapters/adapters` | `tests/security/test_adapters_council_reports.py` | All 15 adapters are declared stubs; `ADAPTER_REGISTRY` module paths are stale (`rex_adapters.*` vs actual `rex_tool_adapters.adapters.*`) and omit frida/lldb/gdb (#361/#363). |
| Executor image admission (digest pin, allow-list, cosign) | implemented | `packages/worker-runtime/src/rex_worker_runtime/admission.py` | `packages/worker-runtime/tests/test_admission.py` | Fail-closed admission; cosign verified as a binary in the admission path. |
| Static-analysis / SCA pipeline | partial | `workers/analysis/src/rex_analysis_worker/tool_runner.py`, `workers/analysis/src/rex_analysis_worker/entrypoint.py` | `workers/analysis/tests/test_extraction.py`, `tests/security/test_extraction.py` | yara/syft parsers run in the sandbox; full pipeline assembly is #363. |
| Binary/firmware reverse-engineering pipeline | absent | — | — | Tracked by #364; adapter stubs only. |
| Mobile static-analysis pipeline | absent | — | — | Tracked by #365. |
| PCAP / network-forensics pipeline | absent | — | — | Tracked by #366. |
| Dynamic-analysis profiles and debugger adapters | absent | — | — | `workers/dynamic` does not exist; tracked by #367. |
| Adapter discovery, health checks, tool inventory | absent | — | — | Tracked by #362. |
| Archive extraction limits (ADR-0017) | implemented | `workers/analysis/src/rex_analysis_worker/extraction.py` | `tests/security/test_extraction.py`, `tests/security/hostile_fixtures.py` | Zip bombs, traversal, symlinks, ratio/depth/count/size/time limits hostile-tested. |

### P6 — Goal engine and investigation orchestration (epic #331)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Goal and investigation lifecycle API | absent | — | — | Tracked by #368; depends on P2/P4 contracts. |
| Task DAG, dependency resolver, scheduler integration | partial | `services/scheduler/src/rex_scheduler/runner.py`, `services/scheduler/src/rex_scheduler/pipelines.py` | `tests/end-to-end/test_walking_skeleton.py`, `services/scheduler/tests/test_scheduler.py` | Skeleton conductor links artifact-stored to real worker runs; no DAG resolver or daemon loop (#369). |
| Goal budgets, pause/resume, checkpoints | partial | `packages/shared-config/src/rex_shared_config/budgets.py` | `tests/security/test_gateway_budget_ledger.py`, `tests/security/test_ai_gateway_budget_ledger.py` | Atomic reserve/refund ledger primitive exists (SQLite durable reference); goal-level budgets and checkpoints are #370. |
| Investigation activity stream and visual task canvas | absent | — | — | Frontend blocked pending the job API (#371, UI #318). |

### P7 — AI Gateway and AI Council (epic #332)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| AI data classification, redaction and outbound policy | implemented | `services/ai-gateway/src/rex_ai_gateway/gateway.py`, `packages/shared-config/src/rex_shared_config/ai_redaction.py` | `tests/security/test_ai_gateway.py` | Fail-closed to restricted, `<rex_data>` delimiting, prompt-injection fixtures; ADR-0012 ratification still pending (#373). |
| Provider connection and consent model | scaffolded | `services/ai-gateway/src/rex_ai_gateway/gateway.py` | `tests/security/test_ai_gateway.py` | `AIProvider` is a Protocol; tests inject fakes — no real provider connector exists (#372). |
| Routing, budgets, quotas, usage accounting | partial | `packages/shared-config/src/rex_shared_config/budgets.py` | `tests/security/test_ai_gateway_budget_ledger.py` | Per-(project, day) atomic reserve/refund proven against the durable SQLite ledger; routing/quotas and the Postgres ledger swap are #374. |
| AI Council strategies and review | scaffolded | `packages/service-kit/src/rex_service_kit/council.py` | `tests/security/test_adapters_council_reports.py` | Session dataclass with multi-model hypotheses; no gateway/model wiring, never produces findings (#375). |
| AI safety evaluation and provider audit trail | partial | `workers/analysis/src/rex_analysis_worker/untrusted_import.py`, `services/ai-gateway/src/rex_ai_gateway/gateway.py` | `tests/security/test_untrusted_import.py`, `tests/security/test_ai_gateway.py` | Untrusted import telemetry and redacted-prompt hashing exist; refusal events are not yet wired to an audit sink (#376). |

### P8 — Knowledge system, MCP and extensions (epic #333)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Versioned knowledge-pack schema and validation | absent | — | — | Tracked by #377. |
| Searchable knowledge registry and project memory | scaffolded | `packages/service-kit/src/rex_service_kit/search.py`, `database/migrations/api/0003_project_memory.up.sql` | `tests/security/test_search.py` | FTS + pgvector SQL and untrusted-source tagging exist as contract; no query execution path or embedding population (#378). |
| Secure MCP server registry and permissions | absent | — | — | Tracked by #379. |
| Extension SDK and signed extension lifecycle | partial | `packages/plugin-sdk/src/rex_plugin_sdk/__init__.py` | `tests/security/test_plugin_sdk.py` | Manifest validation, license allowlist and permit-bound run authorization implemented; plugin loading/execution and signing lifecycle are #380. |

### P9 — Findings, intelligence graph, timeline and reports (epic #334)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Findings lifecycle and severity/confidence model | partial | `packages/service-kit/src/rex_service_kit/findings.py`, `database/migrations/api/0005_findings.up.sql` | `tests/security/test_findings.py` | Table + model + evidence-link validation exist; no API routes or review workflow (#381). |
| Entity and relationship extraction | absent | — | — | Tracked by #382. |
| Provenance-aware graph queries and timeline | absent | — | — | Tracked by #383. |
| Cross-artifact correlation and duplicate detection | absent | — | — | Tracked by #384. |
| Evidence-traceable report generation and export | scaffolded | `packages/service-kit/src/rex_service_kit/reports.py` | `tests/security/test_adapters_council_reports.py` | In-memory compile only; no export surface (#385, UI #322). |

### P10 — Researcher workstation, CLI, SDK, collaboration (epic #335)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| CLI (`rex` Go/Cobra) upload and evidence | implemented | `packages/cli/cmd/upload.go`, `packages/cli/cmd/evidence.go`, `packages/cli/internal/upload/upload.go` | `tests/repo/test_cli_contract.py`, `packages/cli/internal/upload/upload_test.go`, `packages/cli/internal/client/authz_conformance_test.go` | Two commands, token never on argv, streamed upload with server-hash check; parity work tracked by #387. |
| Python SDK | partial | `packages/python-sdk/src/rex_sdk/client.py` | `packages/python-sdk/tests/test_client.py` | Hand-written stdlib transport with contract-conformant errors; covers notes only — no artifact/evidence methods, lagging the TS SDK (#387). |
| TypeScript SDK | implemented | `packages/typescript-sdk/src/client.ts`, `scripts/gen_ts_sdk.py` | `packages/typescript-sdk/test/client.test.ts`, `tests/repo/test_gen_ts_sdk.py` | Generated from `docs/api/openapi.json`; covers upload, evidence, notes + pagination. |
| Researcher workstation integration | absent | — | — | Awaits stable contracts from P1-P9 (#386). |
| Collaboration, review assignment, notifications | absent | — | — | Tracked by #388. |

### P11 — Deployment, observability, backup and release (epic #336)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Reproducible dev stack (Compose) | implemented | `infrastructure/compose/compose.yaml`, `scripts/dev_stack.py` | `tests/integration/test_compose_stack.py`, `tests/repo/test_dev_stack.py`, `tests/repo/test_dev_env.py` | Digest-pinned, localhost-only, per-service NATS credentials; live leg needs `REX_STACK_TESTS=1`. |
| K3s manifests and 3-PC topology (ADR-0020) | implemented | `infrastructure/k3s/kustomization.yaml`, `infrastructure/k3s/rex-control/netpol.yaml`, `infrastructure/k3s/rex-workers/netpol.yaml` | `tests/repo/test_k3s_manifests.py` | Namespace-per-trust-zone, default-deny netpols, no worker-to-Postgres path, digest pinning — all structural; real-cluster smoke is a manual runbook (#389). |
| Automated deployment and upgrade workflow | partial | `infrastructure/pc1-control-plane/install-server.sh`, `infrastructure/pc2-workers/install-agent.sh`, `infrastructure/pc3-security-gateway/install-agent.sh` | `tests/repo/test_k3s_manifests.py` | Install scripts + manifests exist; worker host-service install is documented but not scripted; no upgrade/rollback automation (#390). |
| Observability, alerting, security event monitoring | partial | `infrastructure/compose/prometheus/prometheus.yml`, `infrastructure/compose/prometheus/alerts.yml` | `tests/security/test_observability.py` | Alerts are self-declared skeleton rules and monitoring assets live only in the Compose stack, not k3s (#391). |
| Backup, restore and disaster-recovery verification | partial | `infrastructure/backup-recovery/backup_policy.py`, `infrastructure/backup-recovery/restore_drill.py` | `tests/repo/test_backup_recovery.py` | RPO/RTO policy-as-code and a drill judge exist; the drill consumes a `FakeSnapshotSource` and no restic/WAL execution is implemented (#392). |
| Release pipeline (signed, versioned) | implemented | `scripts/release.py`, `.github/workflows/release.yml` | `tests/repo/test_release.py` | Fail-closed preflight, changelog, signed assets; v1.0.0 shipped with 56 signed assets. |

### P12 — Advanced reverse-engineering capabilities (epic #337)

| Capability | Classification | Source evidence | Test evidence | Caveats |
|---|---|---|---|---|
| Reproducible differential analysis of artifact versions | absent | — | — | Tracked by #393. |
| Memory-forensics workflow (isolated) | absent | — | — | Tracked by #394. |
| OS, driver and IoT firmware research workflows | absent | — | — | Tracked by #395. |
| Protocol reverse-engineering and offline traffic workspace | absent | — | — | Tracked by #396. |
| Reusable research playbooks and templates | absent | — | — | Tracked by #397. |

## Contradictions

Findings from reconciling README, architecture overview, decision register,
ADR index, threat model and the actual code. Resolution belongs to the P0
documentation reconciliation issue #339; none of these are silently ratified
here.

1. `README.md` (*Implementation status*) calls `apps/web` a placeholder with "no Next.js application yet", while `apps/web/` contains the shipped Intelligence Workstation (CSP middleware, OIDC login, upload relay, evidence explorer, 16 unit suites + 3 Playwright specs). Stale documentation — fix in #339.
2. `README.md` marks the scheduler, ai-gateway, integration-service, analysis workers, python-sdk, CLI and k3s deployment as placeholders; all have real code and dedicated tests (see matrix rows above). Stale documentation — fix in #339.
3. `README.md` (*Current security posture*) claims sandbox isolation, permit enforcement, evidence signing and the AI gateway are "not currently delivered operational protections", contradicting implemented + tested code (`packages/worker-runtime/src/rex_worker_runtime/sandbox.py`, `packages/service-kit/src/rex_service_kit/permits.py`, `packages/service-kit/src/rex_service_kit/evidence.py`, `services/ai-gateway/src/rex_ai_gateway/gateway.py`). What is genuinely missing is lab *deployment*, not implementation — the wording must say so (#339).
4. `README.md` (*API and contracts*) lists only health and notes routes and says artifacts/evidence are not exposed; `docs/api/openapi.json` (API 1.2.0) publishes the artifacts upload and evidence routes. Stale documentation — fix in #339.
5. `README.md` (*Development setup*) claims the only checked-in migration is the notes table; `database/migrations/api/` contains nine migrations (audit, project_memory, evidence, findings, grants, permit_jti_unique, audit_integrity, index_cleanup). Stale documentation — fix in #339.
6. `README.md` (*Roadmap → Architecture decisions*) names nine decisions as unresolved that are accepted ADRs (0013, 0016-0023); `CONTRIBUTING.md` §3 and `CLAUDE.md` still instruct contributors not to decide them. Stale documentation — fix in #339.
7. `docs/architecture/overview.md` (*Open decisions*) lists sandbox (#6), PC3 VPN (#9) and external-target proof (#13) as open; ADR-0016/0018/0019 are accepted. Its Level-2 diagram also still offers "gVisor / Firecracker / VM" for the sandbox against decided ADR-0016, and mislabels ADRs by issue number ("VPN role: ADR #9" — ADR-0009 is the policy engine; the VPN ADR is ADR-0018). Stale documentation — fix in #339.
8. `docs/architecture/decision-register.md` claims to list "every Tier B decision" but omits ADR-0016, which self-declares Tier B acceptance by the owner in chat. Register completeness claim is false — fix in #339.
9. `docs/security/threat-model.md` §1/§8 still describe sandbox, identity provider and VPN role as "deliberately open" although ADR-0013/0016/0018 are accepted, and its rule-to-test matrix cites 12 test paths that do not exist (equivalents live under different names). Stale documentation — fix in #339.
10. `SECURITY.md` says "There are no tagged releases yet" and declares Phase 0; tag `v1.0.0` exists and the roadmap phases are well past foundation. Stale documentation — fix in #339.
11. `docs/api/README.md` states a blanket 1 MiB body limit on every operation with a body; the artifacts route allows 2 GiB by design (`packages/service-kit/src/rex_service_kit/ingestion.py`, issue #273). Stale documentation — fix in #339.
12. `infrastructure/README.md` references a `monitoring/` directory that does not exist (monitoring assets live under `infrastructure/compose/`). Documentation drift — fix in #339.
13. The `README.md` (*Intended artifact and analysis coverage*) claim that tools are "not currently available as working REX analysis adapters" is accurate, but the adapter layer itself is drifted: `packages/tool-adapters/src/rex_tool_adapters/__init__.py` `ADAPTER_REGISTRY` points at `rex_adapters.*` module paths that do not exist (actual package is `rex_tool_adapters.adapters`) and omits frida/lldb/gdb despite adapter files existing. Code drift — to be fixed under the adapter-contract issue #361.
14. `docs/security/threat-model.md` §0 leans on `README.md`'s stale claims ("The README and the security review record these as unimplemented"), making the two documents mutually stale; once #339 corrects the README, threat-model §0 must be re-pointed at implemented-vs-deployed reality. Related comment drift: the `packages/service-kit/src/rex_service_kit/evidence.py` docstring implies jti is checked before signing, while the durable guarantee is the UNIQUE `permit_jti` index (`database/migrations/api/0007_permit_jti_unique.up.sql`) plus caller discipline — fix in #339.

## Issue mapping

- **Frontend backlog #304-#323 (epic #323)** — every implementable issue merged and closed (#324, #400-#411); remaining #309 and #318-#322 are blocked on backend contracts with unblocking conditions recorded on the issues. UI capability detail lives in `docs/ui/frontend-capability-matrix.md`.
- **Historical issues #1-#101** — closed; they recorded the original build-out. Where behavior is implemented it appears as a matrix row with its own evidence; where it was never built (worker registration, findings API, reports, knowledge/MCP, goal engine, deployment automation), the remainder is superseded by the corresponding roadmap task inside phase epics #326-#337 and is not re-created as a new issue.
- **Roadmap epics #325-#337** — one epic per phase; every absent/partial/scaffolded row above cites exactly one roadmap issue inside its phase epic, per the dependency map in #399. Cross-phase dependencies (for example #309 waiting on #346/#349) are recorded on the blocked issues themselves.
- **Superseded/duplicate mapping** — the audit found no capability implemented twice under different issues; frontend audit #304 is the UI-side counterpart of this document and is referenced, not duplicated.
