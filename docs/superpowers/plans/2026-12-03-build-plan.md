# Build plan: every issue that does not need the lab PCs

Written 2026-12-03 and revised the same day after an independent review by three critics (classification and dependencies, feasibility, governance and security). It answers one instruction from the owner: *do every open issue that does not use the PCs, keep it readable, scalable and optimised, and always use the latest documents and releases.*

## Scope

- **In scope:** every open issue that can be built, tested and verified on a development machine and in CI.
- **Out of scope:** anything that needs the physical lab (PC 1, PC 2, PC 3): the worker sandbox, the security gateway, K3s on the lab, backups and restore drills, dynamic analysis, exploit validation and external-target testing. The PCs are up now; those issues are a later stage and need facts about the machines.
- **Owner-only decisions** (commercial split, backup destination, RPO/RTO) are not decided here.
- **Gates** (#44, #59, #78, #85, #93, #101) cannot close in this stage because they list owner and lab items. They are reported as *open and blocked*, not as failures.

## Approval and decision model

The repository's own rules say the owner approves the plan of security-sensitive work before code, decides ADRs, and that nobody merges their own pull request. The owner's instruction of 2026-12-03 ("do everything", and "merge it") is treated as follows, and is recorded here so it is visible and reversible:

1. **Plans.** Every issue's plan is posted on the issue *before* any code, naming the hard rules and threat-model tests it touches. For `security` issues the owner's instruction is a **wave-level waiver of per-plan pre-approval, not an approval of any specific plan**: the owner can object on the issue at any time, and nothing irreversible (keys, released artifacts, data, repository settings) is created in this stage.
2. **ADRs are decided in two tiers.** Each is researched against current sources, scored by three judges (security, operability, scalability) and checked by adversarial critics.
   - **Tier A, technology fit** (#2 CLI language, #4 object storage, #5 broker, #11 risk matrix): recorded `accepted` under the owner's standing instruction.
   - **Tier B, security or privacy critical** (#3 identity provider, #7 policy engine, #8 permit signing, #12 AI data classification): recorded `accepted` with a visible *ratification pending* banner, and listed in the [decision register](../../architecture/decision-register.md) for the owner to confirm or supersede. No decision of either tier is irreversible: a superseding ADR replaces it.
   - **#10 and #13** (archive limits, external-target proof) only matter to lab-bound work. They are written as proposals near the end, not decided now. A build issue that needs a decision nobody scheduled (certificate authority, secrets manager, evidence-signing key custody, SDK generation, embedding model, web session model, a Postgres MCP server) decides it in its own plan as an ADR, from the same research process, before code.
3. **Merging.** The author of a change never merges it. A separate merge step runs only after independent reviews (three lenses for `security` issues), an acceptance check against the issue's criteria, and a green CI run; each pull request is updated from `dev` first and merged one at a time with a squash. Nobody uses admin bypass. `CLAUDE.md` says "never merge your own pull request"; this stage merges under the owner's explicit, repeated instruction ("merge it"), with the author and the merger being different agents and an independent review in between. `CLAUDE.md` is left unchanged: the owner can tighten or relax that rule at any time, and the process follows it.
4. **Agent configuration is the owner's.** Nothing under `.claude/` is edited by an agent. Changes to `CLAUDE.md`, `.mcp.json`, workflows and the plugin (#36, #122) are prepared as pull requests and merged only after the owner approves each one.
5. **Closing issues.** An issue closes only when every acceptance criterion is met with evidence. Partial work leaves the issue open and says what remains (#24 until images exist, #28 until #86 to #88, #29 for fixtures needing the sandbox, #99 for lab scope, #32 until the ruleset step).

## Repository facts the plan relies on

- **Rulesets already exist** on `dev` (no deletion, no force-push, linear history, pull request required, squash only) and on `main` (no deletion, no force-push, pull request required, merge commits only). Neither requires status checks or approvals, and neither has bypass actors. #32's ruleset step is therefore small: add the required check `CI passed`, recording the before and after JSON, and nothing that could lock out the sole maintainer.
- **CI** has one aggregate check, `CI passed`, that fails if any needed job failed, was cancelled, or if change detection produced nothing.
- **A repository hook** blocks risky shell patterns for agents; the guards below add checks for the other risks.

## Delivery guards (issue #135, before the first service pull request)

Because many pull requests will be produced by agents, the process itself stops the likeliest mistakes: a committed key or certificate, a binary, a changed agent configuration, a `security` change with no security test, and merge conflicts in the ADR index and lockfiles. Keys used by this stage are **ephemeral dev keys** created at test time or by `just dev-env`, labelled `dev-only`; signers and verifiers are separate interfaces and a verifier refuses a dev-labelled key unless the environment says it is development.

## How the work is run

1. **W0, foundation.** The toolchain bootstrap (#132), this plan (#133), and the decisions that gate the baseline and the first services (#3, #4, #5, #7, #8, #2, #11, #12).
2. **W1, baseline and guards.** The service baseline (#134) and the delivery guards (#135). Without the baseline dozens of parallel changes would invent dozens of conventions.
3. **Then by dependency level** (the table below). An issue starts only when everything it *starts after* has merged; this is checked against the issue graph, not by wave number. Issues on the same level run in parallel, capped by the machine.
4. **Two tiers of verification.** *Locally* an agent runs the gate for the changed package only (`just lint`, `just typecheck`, `just test` for that package) with no container stack and no image build. *CI* runs the full stack, image builds, scans and integration tests. This keeps an 8 GB laptop usable with three heavy builds at once.
5. **Merges are serialised**; a lockfile conflict is resolved by regenerating with the pinned tools, never by hand.
6. After each level the plan is re-read against what really merged.

The critical path is **#3 → #45 → #46 → #48 → #49 → #57 → #79 → #81**, so its decisions are made first.

## Every open issue

| Issue | Title | Plan | Level | Starts after | Why |
|---|---|---|---|---|---|
| #132 | Bootstrap the pinned toolchain without system installs | foundation | L0 | - | Pinned toolchain without system installs; first run of the delivery pipeline |
| #133 | Build plan and engineering standards | foundation | L0 | - | This plan and the engineering standards (reviewed by three independent critics) |
| #134 | Service baseline: stack decision, reference service, service kit and conventions | foundation | L0 | - | Stack decisions, reference service, service kit, DB and container conventions, data-driven tooling |
| #135 | Delivery guards for autonomous contributions | foundation | L0 | - | File, agent-config and security-test guards; generated ADR index; lockfile conflict helper |
| #2 | ADR: CLI language | decide (A) | L0 | - | Technology decision: decided with research, judge panel and adversarial check; accepted under the owner's standing instruction |
| #3 | ADR: Identity provider (OIDC) | decide (B) | L0 | - | Security or privacy critical: same process plus a visible 'ratification pending' banner; listed in the decision register for the owner |
| #4 | ADR: Object storage product | decide (A) | L0 | - | Technology decision: decided with research, judge panel and adversarial check; accepted under the owner's standing instruction |
| #5 | ADR: Message broker | decide (A) | L0 | - | Technology decision: decided with research, judge panel and adversarial check; accepted under the owner's standing instruction |
| #7 | ADR: Policy engine | decide (B) | L0 | - | Security or privacy critical: same process plus a visible 'ratification pending' banner; listed in the decision register for the owner |
| #8 | ADR: Execution-permit signing and revocation protocol | decide (B) | L0 | - | Security or privacy critical: same process plus a visible 'ratification pending' banner; listed in the decision register for the owner |
| #11 | ADR: Risk / severity matrix | decide (A) | L0 | - | Technology decision: decided with research, judge panel and adversarial check; accepted under the owner's standing instruction |
| #12 | ADR: AI data classification and redaction | decide (B) | L0 | - | Security or privacy critical: same process plus a visible 'ratification pending' banner; listed in the decision register for the owner |
| #24 | CI: SBOM generation | build | L0 | - | SBOM for packages now; closes only after #27 produces images |
| #99 | Security review of REX itself | build | L0 | - | Security review of REX itself: control-plane scope only, lab scope listed as open |
| #25 | CI: SAST (CodeQL + Semgrep) with REX hard-rule checks | build | L1 | #134, #135 | SAST: CodeQL and Semgrep with REX hard-rule rules; needs reference service paths |
| #26 | CI: enforce service/package boundaries | build | L1 | #134 | Package-boundary checks; early so every later pull request is checked |
| #27 | CI: container build, lint, scan, sign | build | L1 | #134 | Container build, lint, scan and sign; verified in CI with dry-run publishing only |
| #29 | CI: integration + security test suites on Compose | build | L1 | #134, #135 | Integration and security suites on Compose; fixtures that need #52 stay open |
| #32 | Repo governance: rulesets, CODEOWNERS, templates, policies | build | L1 | #135 | Files now (CODEOWNERS, templates, SECURITY.md, Scorecard); ruleset change (required checks) last, with before and after recorded |
| #45 | Identity: OIDC login and service identities | build | L1 | #3, #134 | OIDC login and service identities |
| #47 | mTLS between services | build | L1 | #3, #134 | mTLS; the certificate-authority ADR is decided in its plan |
| #53 | Job queue and event bus | build | L1 | #5, #134 | Job queue and event bus on the chosen broker |
| #58 | Audit log and secrets management | build | L1 | #134 | Secrets management; the secrets-manager ADR is decided in its plan |
| #86 | Public API v1 (OpenAPI) | build | L1 | #134 | Public API v1: OpenAPI skeleton, error and pagination conventions; earlier than the SDKs that depend on it |
| #96 | Observability stack | build | L1 | #134 | Observability as code in the dev stack; a skeleton early, complete after the last service |
| #31 | CI: release workflow | build | L2 | #24, #27 | Release workflow; dry-run only, tagging and publishing stay with the owner |
| #46 | Authorization: RBAC+ABAC deny-by-default | build | L2 | #7, #45, #134 | RBAC+ABAC deny by default on the chosen policy engine |
| #55 | Execution permits: issue, verify, revoke | build | L2 | #8, #58, #134 | Execution permits; dev keys are ephemeral and labelled dev-only |
| #80 | AI gateway service | build | L2 | #12, #58, #134 | AI gateway; built and tested against a provider fake and recorded fixtures (live verification needs a provider key) |
| #87 | Python SDK | build | L2 | #86 | Python SDK generated from the contracts and the OpenAPI document |
| #88 | TypeScript SDK | build | L2 | #86 | TypeScript SDK; the first TypeScript package, so the TypeScript gate has something real to check |
| #89 | CLI | build | L2 | #2, #86 | CLI on the chosen language |
| #20 | CI: TypeScript lint, type-check, test, build | build | L3 | #88 | TypeScript lint, type-check, test, build; after the TypeScript SDK exists |
| #28 | CI: contract and migration checks | build | L3 | #86, #87, #88 | Contract and migration checks; migration lint first, OpenAPI and SDK checks once #86 to #88 exist |
| #48 | Project isolation across data stores | build | L3 | #46, #134 | Project isolation: row-level security, storage prefixes, cache keys |
| #91 | Web app (Next.js) | build | L3 | #45, #88 | Web app (Next.js); OIDC login; CSP; browser tests |
| #33 | Pre-commit hooks mirroring CI | build | L4 | #20, #135 | Pre-commit hooks mirroring CI; after the TypeScript gate |
| #49 | Object storage integration | build | L4 | #4, #48, #134 | Object storage integration |
| #82 | Project memory and search | build | L4 | #48, #80, #134 | Project memory and search: Postgres full-text first, then pgvector; embedding-model ADR in its plan |
| #50 | Artifact ingestion API | build | L5 | #46, #49, #134 | Ingestion API: streaming upload, 2 GB limit, SHA-256 on the stream |
| #57 | Evidence core: signed, append-only records | build | L5 | #49, #55, #58, #134 | Evidence core; evidence signing and key custody ADR decided in its plan; dev keys only |
| #60 | Tool adapter layer (versioned) | build | L6 | #57, #134 | Tool adapter layer: the contract, limits model, version capture and evidence wiring; enforcement in the sandbox is #54 (lab) |
| #79 | Findings model linked to evidence | build | L6 | #11, #57, #134 | Findings model linked to evidence |
| #61 | Adapter: YARA | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #62 | Adapter: Syft | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #63 | Adapter: Grype | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #64 | Adapter: Semgrep | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #65 | Adapter: Trivy | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #66 | Adapter: Binwalk | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #67 | Adapter: TShark | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #68 | Adapter: Zeek | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #69 | Adapter: radare2 | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #70 | Adapter: Ghidra (headless) | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #71 | Adapter: JADX | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #72 | Adapter: Apktool | build | L7 | #60 | Static-analysis adapters in containers on benign fixtures; the sandbox is #54 (lab). Heavy ones (Ghidra, JADX) decided per adapter |
| #81 | AI Council: multi-model interpretation | build | L7 | #79, #80, #134 | AI Council on the gateway fake; hypotheses never become findings |
| #84 | Report generation | build | L7 | #79, #134 | Report generation |
| #36 | Adopt ponytail Claude Code plugin | owner first | L0 | - | Third-party plugin and agent configuration: prepare the pull request, merge only after the owner approves |
| #122 | Add read-only Postgres MCP server to .mcp.json | owner first | L0 | - | Choose a maintained read-only server or defer (a defer outcome keeps the issue open); changes .mcp.json, so the owner approves |
| #10 | ADR: Archive extraction limit defaults | later | - | - | Its consumers are lab-bound; written as a proposal near the end, not decided now |
| #13 | ADR: External-target authorization proof | later | - | - | Its consumers are lab-bound; written as a proposal near the end, not decided now |
| #15 | ADR: Backup destination | owner | - | - | Business or infrastructure choice only the owner can make |
| #16 | ADR: RPO / RTO targets | owner | - | - | Business or infrastructure choice only the owner can make |
| #17 | ADR: Commercial / open-source split | owner | - | - | Business or infrastructure choice only the owner can make |
| #6 | ADR: Sandbox technology | lab PCs | - | - | Needs facts about the lab machines |
| #9 | ADR: PC 3 VPN role | lab PCs | - | - | Needs facts about the lab machines |
| #14 | ADR: K3s topology for the 3-PC lab | lab PCs | - | - | Needs facts about the lab machines |
| #54 | Worker runtime and sandbox isolation | lab PCs | - | - | Hostile content runs in the sandbox on PC 2 |
| #56 | PC 3 security gateway | lab PCs | - | - | PC 3 security gateway |
| #94 | Exploit validation (offline first) | lab PCs | - | - | Validation and external-target testing need the isolated lab and gateway |
| #95 | External-target testing with verified authorization | lab PCs | - | - | Validation and external-target testing need the isolated lab and gateway |
| #97 | K3s deployment on the 3-PC lab | lab PCs | - | - | K3s on the lab, backups, restore drills |
| #98 | Backup and recovery | lab PCs | - | - | K3s on the lab, backups, restore drills |
| #30 | CI: end-to-end and performance tests | blocked | - | - | Needs the walking skeleton (#77) |
| #51 | Content identification worker | blocked | - | - | Needs the worker sandbox (#54) |
| #52 | Safe archive extraction | blocked | - | - | Needs the worker sandbox (#54) |
| #73 | Adapter: Frida | blocked | - | - | Dynamic analysis: sandbox and execution permits on PC 2 |
| #74 | Adapter: GDB | blocked | - | - | Dynamic analysis: sandbox and execution permits on PC 2 |
| #75 | Adapter: LLDB | blocked | - | - | Dynamic analysis: sandbox and execution permits on PC 2 |
| #76 | Scheduler: analysis pipelines per artifact type | blocked | - | - | Needs content identification (#51) and the worker runtime |
| #77 | Walking skeleton: upload -> identify -> analyze -> evidence -> view | blocked | - | - | Needs content identification (#51) and the worker runtime |
| #83 | Import chats and documents as untrusted input | blocked | - | - | Needs the worker sandbox (#54) |
| #90 | Plugin SDK | blocked | - | - | Plugins run only in workers with permits (#54) |
| #92 | Integration service | blocked | - | - | Outbound only through the PC 3 gateway (#56) |
| #100 | Release 1.0 | blocked | - | - | Needs every gate |
| #44 | GATE: Phase 0 Foundation | gate | - | - | Cannot close in this stage: lists owner and lab items. Reported as open and blocked, not as a failure |
| #59 | GATE: Phase 1 Trust and data | gate | - | - | Cannot close in this stage: lists owner and lab items. Reported as open and blocked, not as a failure |
| #78 | GATE: Phase 2 Analysis + walking skeleton | gate | - | - | Cannot close in this stage: lists owner and lab items. Reported as open and blocked, not as a failure |
| #85 | GATE: Phase 3 Intelligence | gate | - | - | Cannot close in this stage: lists owner and lab items. Reported as open and blocked, not as a failure |
| #93 | GATE: Phase 4 Interfaces | gate | - | - | Cannot close in this stage: lists owner and lab items. Reported as open and blocked, not as a failure |
| #101 | GATE: Phase 5 Validation, deployment, release | gate | - | - | Cannot close in this stage: lists owner and lab items. Reported as open and blocked, not as a failure |
| #102 | EPIC: Unresolved architecture decisions | epic | - | - | Tracking issue: ticked as its children close |
| #103 | EPIC: CI/CD, repo governance and supply chain | epic | - | - | Tracking issue: ticked as its children close |
| #104 | EPIC: Developer tooling, agents and MCP | epic | - | - | Tracking issue: ticked as its children close |
| #105 | EPIC: Phase 0 - Foundation | epic | - | - | Tracking issue: ticked as its children close |
| #106 | EPIC: Phase 1 - Trust and data | epic | - | - | Tracking issue: ticked as its children close |
| #107 | EPIC: Phase 2 - Analysis + walking skeleton | epic | - | - | Tracking issue: ticked as its children close |
| #108 | EPIC: Phase 3 - Intelligence | epic | - | - | Tracking issue: ticked as its children close |
| #109 | EPIC: Phase 4 - Interfaces | epic | - | - | Tracking issue: ticked as its children close |
| #110 | EPIC: Phase 5 - Validation, deployment, release | epic | - | - | Tracking issue: ticked as its children close |
| #111 | Dependency map & build order | epic | - | - | Tracking issue: ticked as its children close |

**Legend.** *foundation* = the work that makes the rest safe and coherent; *decide (A/B)* = ADR tier from the approval model above; *build* = implement; *owner first* = prepared, merged only with the owner's approval; *later* = written as a proposal near the end; *owner* = waits for the owner; *lab PCs* = needs the physical machines; *blocked* = depends on one of those; *gate* and *epic* = bookkeeping. **Level** counts the longest chain of unfinished work a build issue starts after.

## Where each hard-rule test is owned

Every planned test in the [threat model](../../security/threat-model.md) belongs to one issue, so none is forgotten.

| Planned tests (`tests/security/`) | Owner | Rule |
|---|---|---|
| `test_logging.py` | #42 (done) | 9 |
| `test_authz.py`, `test_policy*.py` | #46 | 3, 10 |
| `test_project_isolation.py` | #48 (and #82 for AI context, #49 for storage keys) | 10 |
| `test_presigned.py`, `test_storage.py` | #49 | 3, 4, 10 |
| `test_upload_limits.py` | #50 | 4 |
| `test_permits.py` | #55 | 8, 11 |
| `test_evidence.py` | #57 | 8, 11 |
| `test_crypto.py` | #25 (Semgrep rule) with #57 | 11 |
| `test_api_boundary.py` | #26 and #25 | 2 |
| `test_ai_gateway.py` | #80 (and #81 for the Council) | 1, 8, 9, 12 |
| `test_audit.py` | #58 | 8 |
| `test_contracts.py` | #28 | 13 |
| `test_supply_chain.py`, `test_repo_guards.py` | #25, #32, #135 | 9, 14 |
| `test_tool_output.py` | #60 (contract); enforcement in the sandbox is lab-bound | 1 |
| `test_extraction.py`, `test_worker_*`, `test_gateway.py`, `test_authorization_proof.py` | lab-bound (#52, #54, #56, #95) | 1, 5, 6, 7 |

**Rules left unprotected at the end of this stage:** 5 (extraction limits in the sandbox), 6 (external-target authorization), 7 (gateway enforcement) and the "identify by bytes" half of 4; and rule 1 only at the contract level until the sandbox exists.

## What "done" means for an issue

All of these, with evidence in the pull request:

1. Every acceptance criterion met by a test or a read-back, not by an assertion.
2. For `security` issues, a regression test under `tests/security/` that fails without the change.
3. Docs, ADRs and changelogs updated in the same pull request.
4. `just lint`, `just typecheck`, `just test` and `just guards` pass, and so does CI, with no required job skipped.
5. An independent review found nothing blocking (three lenses for `security` issues), or it was fixed and re-checked.
6. The latest stable official documentation and releases were checked for every tool and library used, and versions are pinned exactly.
7. Work verified only against a fake (the AI provider) says so, and the issue records that live verification waits for the owner.

## Risks

- **Scale.** About 45 build issues is a lot of code. Mitigation: the baseline, slices per issue, independent review, CI as the gate, re-reading the plan between levels.
- **A decision taken for the owner turns out wrong.** Mitigation: two-tier ADR process, a banner and register for the security-critical ones, and superseding ADRs; nothing irreversible is created.
- **Parallel changes touching shared files.** Mitigation: the baseline makes tooling data-driven (workspace members by glob, mypy and coverage discovered), the ADR index is generated, lockfile conflicts are regenerated, merges are serialised.
- **A small development machine (8 GB).** Mitigation: local gate for the changed package only, one shared container stack, full integration in CI, at most three heavy builds at once, Docker Desktop stopped when idle.
- **A subtly wrong security change merged without a human.** Mitigation: three-lens independent review, a re-check after fixes, acceptance verification, the security-test guard, the file and agent-configuration guards, and the owner's list of Tier B decisions and `security` pull requests to read.
- **Verification without the lab or provider keys.** Anything that needs the PCs or a provider account is listed and is not claimed.
