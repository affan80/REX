# REX traceability register

Maps historical issues #1-#101, the frontend backlog #304-#323 and the
roadmap tasks #325-#399 to delivered code, tests and current status
(issue #340, epic #325). Closed issues are historical status, not proof of
current completeness: where a closed issue's capability is only partially
delivered, the follow-up is flagged in the flagged-follow-ups section and routed to
exactly one roadmap task — closed issues are not reopened automatically.

Per-capability classification with source/test evidence lives in the
[capability matrix](capability-matrix.md); the frontend baseline lives in
`docs/ui/frontend-capability-matrix.md`. This register is the issue-to-
subsystem view of the same evidence.

## Subsystem register

| Subsystem | Issues | Code paths | Tests | Status |
|---|---|---|---|---|
| API service | #50, #77, #86, #345 | `services/api/src/rex_api/app.py`, `services/api/src/rex_api/notes.py`, `services/api/src/rex_api/artifacts.py`, `services/api/src/rex_api/projects.py`, `services/api/src/rex_api/memberships.py`, `services/api/src/rex_api/authorization.py` | `services/api/tests/test_notes.py`, `services/api/tests/test_projects.py`, `services/api/tests/test_membership.py`, `tests/security/test_membership_authz.py`, `tests/security/test_authz.py`, `tests/security/test_projects_authz.py`, `tests/security/test_deny_by_default.py`, `tests/contract/test_authz_contract.py` | partial |
| Service kit | #42, #48, #53 | `packages/service-kit/src/rex_service_kit/app.py`, `packages/service-kit/src/rex_service_kit/policy.py`, `packages/service-kit/src/rex_service_kit/db.py`, `packages/service-kit/src/rex_service_kit/broker.py`, `packages/service-kit/src/rex_service_kit/audit.py` | `packages/service-kit/tests/test_app.py`, `tests/security/test_policy_conformance.py`, `tests/security/test_project_isolation.py`, `tests/security/test_job_queue.py`, `tests/security/test_audit.py` | delivered |
| Scheduler | #76, #53, #369 | `services/scheduler/src/rex_scheduler/pipelines.py`, `services/scheduler/src/rex_scheduler/scheduler.py`, `services/scheduler/src/rex_scheduler/runner.py` | `services/scheduler/tests/test_pipelines.py`, `services/scheduler/tests/test_scheduler.py`, `tests/security/test_scheduler_replay.py`, `tests/end-to-end/test_walking_skeleton.py` | partial |
| AI gateway | #80, #12, #372 | `services/ai-gateway/src/rex_ai_gateway/gateway.py`, `packages/shared-config/src/rex_shared_config/ai_redaction.py`, `packages/shared-config/src/rex_shared_config/budgets.py` | `tests/security/test_ai_gateway.py`, `tests/security/test_ai_gateway_budget_ledger.py` | partial |
| Integration service | #92, #56, #354 | `services/integration-service/src/rex_integration_service/config.py`, `services/integration-service/src/rex_integration_service/dispatcher.py` | `tests/security/test_integration_service.py`, `tests/security/test_pc3_gateway.py` | partial |
| Worker runtime | #54, #94 | `packages/worker-runtime/src/rex_worker_runtime/worker.py`, `packages/worker-runtime/src/rex_worker_runtime/sandbox.py`, `packages/worker-runtime/src/rex_worker_runtime/launcher.py`, `packages/worker-runtime/src/rex_worker_runtime/admission.py` | `packages/worker-runtime/tests/test_worker.py`, `packages/worker-runtime/tests/test_sandbox.py`, `packages/worker-runtime/tests/test_admission.py`, `tests/security/test_worker_sandbox.py` | delivered |
| Analysis worker | #51, #52, #83, #94 | `workers/analysis/src/rex_analysis_worker/entrypoint.py`, `workers/analysis/src/rex_analysis_worker/identify.py`, `workers/analysis/src/rex_analysis_worker/extraction.py`, `workers/analysis/src/rex_analysis_worker/untrusted_import.py` | `workers/analysis/tests/test_identify.py`, `workers/analysis/tests/test_extraction.py`, `tests/security/test_extraction.py`, `tests/security/test_untrusted_import.py` | delivered |
| Validation worker | #94, #95, #354 | `workers/validation/src/rex_validation_worker/runner.py`, `workers/validation/src/rex_validation_worker/scope.py` | `tests/security/test_exploit_validation.py`, `tests/security/test_external_target_authorization.py` | partial |
| Tool adapters | #60, #361 | `packages/tool-adapters/src/rex_tool_adapters/__init__.py`, `packages/tool-adapters/src/rex_tool_adapters/adapters` | `packages/tool-adapters/tests/test_adapter_layer.py`, `tests/security/test_adapters_council_reports.py` | scaffold |
| Evidence | #57, #356 | `packages/service-kit/src/rex_service_kit/evidence.py`, `services/api/src/rex_api/artifacts.py`, `database/migrations/api/*.up.sql` | `tests/security/test_evidence.py`, `tests/security/test_audit_integrity.py`, `tests/repo/test_audit_integrity_live.py`, `services/api/tests/test_evidence_authz.py` | delivered |
| Execution permits | #55, #8 | `packages/service-kit/src/rex_service_kit/permits.py`, `packages/service-kit/src/rex_service_kit/target_scope.py` | `tests/security/test_permits.py`, `tests/security/test_permit_token_layer.py` | delivered |
| PC 3 gateway | #56, #95, #13, #9, #354 | `packages/service-kit/src/rex_service_kit/gateway.py`, `packages/service-kit/src/rex_service_kit/egress_pinning.py`, `infrastructure/pc3-security-gateway/install-agent.sh` | `tests/security/test_pc3_gateway.py`, `tests/security/test_gateway_budget_ledger.py`, `tests/security/test_egress_pinning.py`, `tests/security/test_external_target_authorization.py` | partial |
| Contracts and codegen | #41, #26 | `packages/contracts/schemas`, `scripts/gen_contracts.py`, `scripts/gen_openapi.py`, `scripts/gen_ts_sdk.py` | `tests/contract/test_contracts.py`, `tests/contract/test_openapi.py`, `tests/repo/test_gen_contracts.py`, `tests/repo/test_gen_openapi.py`, `tests/repo/test_gen_ts_sdk.py`, `tests/repo/test_check_api_breaking.py` | delivered |
| Migrations and database | #28, #48 | `packages/migrations/src/rex_migrations/runner.py`, `database/migrations/api/*.up.sql` | `packages/migrations/tests/test_real_tree.py`, `tests/repo/test_check_migrations.py`, `tests/repo/test_migration_grants.py` | delivered |
| Shared configuration | #42 | `packages/shared-config/src/rex_shared_config/settings.py`, `packages/shared-config/src/rex_shared_config/logging.py`, `packages/shared-config/src/rex_shared_config/redaction.py` | `packages/shared-config/tests/test_settings.py`, `tests/security/test_logging.py`, `tests/security/test_logging_hardening.py` | delivered |
| Python SDK | #87, #387 | `packages/python-sdk/src/rex_sdk/client.py` | `packages/python-sdk/tests/test_client.py`, `tests/integration/test_authz_conformance.py` | partial |
| TypeScript SDK | #88 | `packages/typescript-sdk/src/client.ts`, `packages/typescript-sdk/src/generated/api.ts` | `packages/typescript-sdk/test/client.test.ts`, `tests/repo/test_gen_ts_sdk.py`, `tests/repo/test_typescript_gate.py` | delivered |
| CLI | #89, #387 | `packages/cli/cmd/upload.go`, `packages/cli/cmd/evidence.go`, `packages/cli/internal/upload/upload.go` | `packages/cli/internal/upload/upload_test.go`, `packages/cli/internal/client/authz_conformance_test.go`, `tests/repo/test_cli_contract.py` | partial |
| Plugin SDK | #90, #380 | `packages/plugin-sdk/src/rex_plugin_sdk/__init__.py` | `tests/security/test_plugin_sdk.py` | partial |
| Web application | #91, #323, #349 | `apps/web/src/middleware.ts`, `apps/web/src/lib/oidc.ts`, `apps/web/src/app/api/auth/callback/route.ts`, `apps/web/src/components/artifacts/upload-panel.tsx`, `apps/web/src/components/evidence/evidence-explorer.tsx` | `apps/web/test/oidc.test.ts`, `apps/web/test/session.test.ts`, `apps/web/e2e/web.spec.ts`, `apps/web/e2e/workflows.spec.ts`, `apps/web/e2e/accessibility.spec.ts` | partial |
| Infrastructure | #43, #97, #98, #389 | `infrastructure/compose/compose.yaml`, `infrastructure/k3s/kustomization.yaml`, `infrastructure/backup-recovery/backup_policy.py`, `infrastructure/pc1-control-plane/install-server.sh` | `tests/integration/test_compose_stack.py`, `tests/repo/test_dev_stack.py`, `tests/repo/test_k3s_manifests.py`, `tests/repo/test_backup_recovery.py` | partial |
| CI and supply chain | #18, #19, #20, #21, #22, #23, #24, #25, #27, #29, #30 | `.github/workflows/ci.yml`, `.github/workflows/containers.yml`, `.github/workflows/sbom.yml`, `scripts/bootstrap_tools.py` | `tests/repo/test_check_workflows.py`, `tests/repo/test_ci_changes.py`, `tests/security/test_secret_scanning.py`, `tests/security/test_dependency_scanning.py`, `tests/security/test_sast_workflow.py` | delivered |
| Security test suite | #40, #99 | `tests/security`, `docs/security/threat-model.md` | `tests/security/test_exploit_validation.py`, `tests/security/test_worker_sandbox.py`, `tests/security/test_external_target_authorization.py`, `tests/security/test_permit_token_layer.py`, `tests/security/test_mtls.py` | delivered |
| Documentation and governance | #32, #38, #39, #40, #338, #339 | `docs/architecture/overview.md`, `docs/architecture/capability-matrix.md`, `docs/architecture/traceability-register.md`, `docs/security/threat-model.md`, `SECURITY.md` | `tests/repo/test_check_docs.py`, `tests/repo/test_capability_matrix.py`, `tests/repo/test_p0_doc_reconciliation.py`, `tests/repo/test_traceability_register.py`, `tests/repo/test_check_pr_policy.py`, `tests/repo/test_agent_policy.py` | delivered |
| Release | #31, #100 | `scripts/release.py`, `.github/workflows/release.yml` | `tests/repo/test_release.py` | delivered |

Status vocabulary matches the capability matrix: `delivered` (implemented and tested), `partial` (implemented with a material gap), `scaffold` (structure without function), `planned` (designed, unbuilt), `gate` (phase gate issue). The Phase GATE issues #44, #59, #78, #85, #93, #101 are closed historical milestones; the phase-gate discipline they introduced is carried by the CI gate and the phase epics #326-#337.

## Historical issues

Issues **#1-#101** are closed. Their mapping:

- **#1-#17 (ADR decisions)** — each recorded an architecture decision: #1 → ADR-0002, #2 → ADR-0006, #3 → [ADR-0013](../adr/0013-keycloak-oidc-identity-provider.md), #4 → ADR-0007, #5 → ADR-0008, #6 → [ADR-0016](../adr/0016-sandbox-technology.md), #7 → ADR-0009, #8 → ADR-0010, #9 → [ADR-0018](../adr/0018-pc3-vpn-role.md), #10 → ADR-0017, #11 → ADR-0011, #12 → ADR-0012, #13 → [ADR-0019](../adr/0019-external-target-authorization-proof.md), #14 → ADR-0020, #15 → ADR-0021, #16 → ADR-0022, #17 → ADR-0023. All accepted; ratification state tracked in [decision-register.md](decision-register.md).
- **#18-#31 (CI workflows)** — delivered: eight workflows (ci, sast, containers, dependency-audit, sbom, performance, release, scorecard) plus the pre-commit and repo-guard mirror suite.
- **#32-#39 (governance and tooling)** — delivered: rulesets, templates, agent policy, pinned toolchain, monorepo layout, licence policy, docs skeleton and ADR process.
- **#40 (threat model)** — delivered as `docs/security/threat-model.md`, reconciled with the implementation by #339 and guarded by `tests/repo/test_p0_doc_reconciliation.py`.
- **#44, #59, #78, #85, #93, #101 (phase GATEs)** — closed milestones. The walking skeleton (#77/#78) remains the end-to-end proof (`tests/end-to-end/test_walking_skeleton.py`).
- **#45-#58 (trust and data)** — sandbox (#54), permits (#55), PC 3 gateway logic (#56), evidence (#57), audit and isolation (#48, #58), storage (#49), ingestion (#50), identification (#51), extraction (#52), job queue (#53) delivered; identity (#45), HTTP authorization wiring (#46), mTLS deployment (#47) delivered partially and routed to #341/#342/#344.
- **#60-#76 (analysis)** — adapter contract (#60) delivered; per-tool adapters #61-#75 remain declared stubs; scheduler pipelines (#76) delivered without a production daemon loop.
- **#77 (walking skeleton)** — delivered end to end: upload → identify → analyze → evidence → view, covered by `tests/end-to-end/test_walking_skeleton.py`.
- **#79-#84 (intelligence)** — findings model (#79), AI gateway policy (#80), Council (#81), project memory/search (#82) and reports (#84) delivered as partial or scaffold; untrusted import (#83) delivered.
- **#86-#92 (interfaces)** — public API v1 (#86) and TypeScript SDK (#88) delivered; Python SDK (#87), CLI (#89), plugin SDK (#90) and integration service (#92) partial; web app (#91) delivered as the workstation core.
- **#94-#100 (validation and release)** — exploit validation (#94) and external-target authorization (#95) delivered; observability (#96), K3s deployment (#97) and backup/recovery (#98) partial; security review (#99) delivered; release 1.0 (#100) delivered (v1.0.0 published with signed assets; npm/PyPI trusted-publisher reruns remain tracked on #100 itself).

## Frontend backlog

The UI epic [#323] indexes issues #304-#322; detailed evidence lives in `docs/ui/frontend-capability-matrix.md`.

- Delivered and merged: #304 (PR #324, audit baseline), #305 (PR #400, design tokens), #306 (PR #401, application shell), #307 (PR #402, OIDC browser flow), #314 (PR #403, CSP/security headers), #315 (PR #404, shared states), #308 (PR #405, health overview), #313 (PR #406, trust components), #310 (PR #407, streamed upload), #311 (PR #408, upload receipt), #312 (PR #409, evidence explorer), #316 (PR #410, a11y/responsive QA), #317 (PR #411, E2E coverage).
- Blocked pending backend contracts: #309 (project notes UI — unblocked when P2 #346/#349 or session claims land), #318 (analysis jobs — job API), #319 (findings — findings API/review model), #320 (intelligence graph — relationship/provenance API), #321 (AI Council — orchestration contract), #322 (reports — report generation/export API).

## Roadmap tasks

Roadmap epics **#325-#337** carry all new tasks (P0 audit #338-#340 complete; per-capability tasks live inside their phase epic — see the [capability matrix](capability-matrix.md) and the dependency map in #399):

| Epic | Phase | Focus | Register status |
|---|---|---|---|
| #325 | P0 | Foundation truth (audit #338, docs #339, register #340) | delivered |
| #326 | P1 | Identity, authorization, project governance (#341-#344) | partial |
| #327 | P2 | Projects, artifact lifecycle, workspaces (#345-#349) | partial |
| #328 | P3 | Extraction, permits, distributed workers (#350-#355) | partial |
| #329 | P4 | Cryptographic evidence and provenance (#356-#360) | partial |
| #330 | P5 | Tool adapters and pipelines (#361-#367) | partial |
| #331 | P6 | Goal engine and investigation orchestration (#368-#371) | partial |
| #332 | P7 | AI Gateway and AI Council (#372-#376) | partial |
| #333 | P8 | Knowledge system, MCP, extensions (#377-#380) | partial |
| #334 | P9 | Findings, graph, timeline, reports (#381-#385) | partial |
| #335 | P10 | Researcher workstation, CLI, SDK, collaboration (#386-#388) | partial |
| #336 | P11 | Deployment, observability, backup, release (#389-#392) | partial |
| #337 | P12 | Advanced reverse-engineering capabilities (#393-#397) | planned |

Cross-phase dependencies documented: #309 (P2 → UI backlog), #349 (P2 → P4 provenance contract), #355 (P3 → P4 evidence contract), #363-#367 (P5 → P3 isolation/evidence), #371 (P6 → UI shell #306), #375 (P7 → P9 findings foundation #381), #386 (P10 → P1-P9 contracts + #323), #392 (P11 → P4 #357). The [roadmap #399] records the full task-level dependency map; every roadmap task maps to exactly one phase epic.

## Flagged follow-ups

Closed issues with incomplete implementation, routed to their roadmap task without reopening:

- #45 identity (browser OIDC shipped, API-side federation missing) → #341.
- #46 authorization (policy engine shipped, HTTP enforcement wiring missing) → #342.
- #47 mTLS (handshake semantics tested, no certificate issuance/rotation wiring) → #344.
- #56 PC 3 gateway (control logic shipped, egress transport unbuilt) → #354.
- #58 secrets management (audit trail shipped, production vault wiring missing) → #344.
- #60-#75 tool adapters (contract shipped, all adapters stubs, registry paths drifted) → #361 (pipelines: #363-#367).
- #76 scheduler (pipelines/runner shipped, no production daemon loop) → #369.
- #79 findings (model/table shipped, no API routes) → #381.
- #80 AI gateway (policy shipped, no real provider connector) → #372.
- #81 AI Council (session dataclass scaffolded) → #375.
- #82 project memory/search (FTS/pgvector SQL scaffolded, no execution path) → #378.
- #84 reports (in-memory compile scaffolded) → #385.
- #87 Python SDK (notes surface only, no artifacts/evidence methods) → #387.
- #89 CLI (upload/evidence shipped, parity work open) → #387.
- #90 plugin SDK (manifest validation and permit-bound authorization shipped, no loader) → #380.
- #91 web app (workstation core shipped, project-identity screens blocked) → #309 (and P2 #346/#349).
- #92 integration service (gateway-gated dispatch shipped, dev-grade config/transport) → #354.
- #96 observability (compose skeleton alerts, no k3s-level monitoring) → #391.
- #97 K3s deployment (manifests and install scripts shipped, no actual cluster deployment) → #389/#390.
- #98 backup/recovery (policy-as-code and drill judge shipped, no restic/WAL execution) → #392.
