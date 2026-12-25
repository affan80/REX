# REX threat model and security test plan

Status: v1 (originally issue #40), reviewed for issue #99 on 2026-12-08, reconciled with the accepted ADR register and the shipped implementation for issue #339 on 2026-12-25. This is a **target-design threat model**, not a deployment attestation. Mitigations marked as tested below are exercised in CI against the in-tree code; exercising them as deployed controls in the three-PC lab is still outstanding (P11, #389-#392).

## 0. Current implementation inventory

The repository now contains security-related tests and CI controls. The blanket statement that no security tests exist is obsolete.

- **Runtime/security behaviour with source-level evidence:** `tests/security/test_logging.py` exercises secret redaction through the logging pipeline; `tests/security/test_project_isolation.py` exercises PostgreSQL row-level security with a real database when `REX_STACK_TESTS=1`.
- **Repository and supply-chain guardrails:** CI runs secret scanning, dependency vulnerability scanning, dependency review, repository/documentation guards and pull-request policy checks. These protect the repository and build pipeline; they do not provide runtime isolation for artifacts or workers.
- **Test-reference traceability:** the rule-to-test matrix below cites only tests that exist in the tree with the cited function names; `tests/repo/test_p0_doc_reconciliation.py` fails when a cited test disappears. A cited name proves the mitigation is regression-tested in-tree, not that it is deployed in the lab.
- **Implemented and regression-tested in-tree** (see the matrix): worker sandbox hardening, execution permits (PASETO v4.public, single-use), evidence signing and append-only persistence, PC 3 gateway decision logic, AI classification/redaction, deny-by-default authorization, RLS project isolation, extraction limits.
- **Not established by this inventory:** the three-PC lab deployment itself, k3s-level monitoring and alerting, verified backup/restore drills, and production identity federation. The [capability matrix](../architecture/capability-matrix.md) records the per-capability status; the [security review](security-review.md) records the risk disposition.


REX stores, analyses and reports on **hostile** artifacts (malware, firmware, exploits) and sends redacted context to AI providers, in a **public** repository with a sole maintainer. The threat model asks one question per boundary: *what can an attacker who controls the content on this side do to the other side?*

> **AI is a helper, never proof. Evidence is proof.** Every mitigation below assumes tool output, AI output and artifact content are attacker-controlled until a trusted component has verified them.

## 1. Scope, method and references

- **Scope:** the target architecture in [`overview.md`](../architecture/overview.md) (PC 1, PC 2, PC 3), the AI path, and the repository and CI that build it. Mitigations name a *role* (for example "sandbox", "policy engine") plus the ADR that selected the technology: sandbox hardened Docker (ADR-0016), policy decision table (ADR-0009), Keycloak OIDC (ADR-0013), WireGuard on PC 3 (ADR-0018).
- **Method:** [STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats) (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege) applied to each trust boundary.
- **AI-specific threats** are cross-checked against the OWASP GenAI Security Project's [Top 10 for LLM Applications (2026 edition)](https://genai.owasp.org/announcement/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/) and [Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/), and against [MITRE ATLAS](https://atlas.mitre.org/), which now releases monthly (version `YYYY.MM`). Re-check them at each review (§8), because all three change quickly.
- **Hard rules:** numbered 1 to 14 and summarized in [`CLAUDE.md`](../../CLAUDE.md). That file itself says its wording is reconstructed and awaiting owner review (#35); the matrix summaries are aligned to it for consistency, not treated as owner-ratified policy. If the owner supplies different wording, the owner's wording wins.

## 2. Assets and attackers

| Asset | Why it matters |
|---|---|
| Uploaded artifacts and extracted content | Hostile by definition; also confidential to their project |
| Signing keys, credentials, provider API keys | Compromise lets an attacker forge evidence or impersonate REX |
| Signed evidence and findings | The only thing REX treats as proof |
| Per-project data (artifacts, results, AI context) | Customers must never see each other's data |
| Analysis capacity and AI budget | Cheap to exhaust, expensive to run |
| The repository, CI and release pipeline | A compromise here ships to every user |

| Attacker | Capability assumed |
|---|---|
| **A1** Malicious artifact author | Controls every byte and string inside an artifact, including metadata, embedded text and archive structure |
| **A2** Malicious or curious user | Valid account in one project; crafts API requests; tries other projects |
| **A3** Compromised worker | Code execution inside a PC 2 sandbox, from a malicious artifact exploiting a tool |
| **A4** Network adversary and hostile target | Controls anything a worker can reach or that answers it |
| **A5** Supply-chain or CI adversary | Controls a dependency, a GitHub Action, a pull request from a fork, or text an AI agent will read |

Out of scope for v1 (tracked in #99): physical access to the lab machines, compromise of the identity provider or of an AI provider itself, and nation-state hypervisor escapes. A3 is *assumed* to happen; the design aims to limit what it gains.

## 3. Trust zones: PC 1, PC 2, PC 3

| Zone | Trust | Holds | Must never hold or do |
|---|---|---|---|
| **PC 1** control plane | Trusted | API, scheduler, AI gateway, integration service, evidence service, database, signing keys | Parse, unpack or execute an untrusted artifact |
| **PC 2** workers | **Untrusted execution** | Sandboxed analysis, dynamic, RE and validation workers; one artifact per job | Control-plane credentials, signing keys, other projects' data, direct internet access |
| **PC 3** security gateway | Trusted, hardened | The only egress path for workers; enforces destinations, protocols and budgets | Trust any value a worker supplies |

Trust flows one way. PC 2 returns raw results; the evidence service on PC 1 hashes, signs and records them. PC 2 gets per-job, short-lived, pre-signed access to a single artifact and an execution permit, nothing else.

## 4. Trust boundaries

| ID | Boundary | Crosses it |
|---|---|---|
| **B1** | User ↔ API | Uploads, requests, tokens |
| **B2** | API ↔ object storage and database | Raw artifacts, per-project records |
| **B3** | PC 1 ↔ PC 2 | Jobs, execution permits, pre-signed artifact access, raw results |
| **B4** | PC 2 ↔ PC 3 ↔ internet | All worker network traffic |
| **B5** | Platform ↔ AI providers | Redacted, classified context out; model output in |
| **B6** | Agents ↔ repository | AI-agent actions, issue text, docs, tool output the agent reads |
| **B7** | CI ↔ third-party actions and dependencies | Workflow code, packages, container images |

## 5. Threats per boundary

Columns: **T** = threat id, **S** = STRIDE category, **Rules** = hard rules (§6) that the target mitigation is intended to enforce. The mitigation column describes a design requirement, not a verified deployed control. Test identifiers are references from the original coverage plan; consult §0 and the issue #99 review register before treating any reference as implemented.

### B1: User ↔ API

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| B1-1 | S, E | A2 uses another user's or project's object id (IDOR) or a stale token | Authorization checked per project **and** per operation on every route; the default is deny. One typed decision table behind `decide()`: an unlisted operation, a missing role or attribute, or any error is a deny; roles are read per project in the request's transaction, never cached across projects; every decision is audited with its rule and policy version ([ADR-0009](../adr/0009-policy-engine.md), conditions 1 to 6) | 3, 10 | `tests/security/test_authz.py::test_unlisted_route_is_denied`, `tests/security/test_authz.py::test_other_project_object_id_is_denied`, `tests/security/test_policy_conformance.py` |
| B1-2 | D | Oversized or never-ending upload, or a decompression bomb, exhausts API or storage | Hard 2 GB limit enforced while streaming; content-based type identification, never the filename or declared MIME type | 4, 5 | `tests/security/test_ingestion.py::test_upload_over_2gb_is_rejected_by_header`, `tests/security/test_ingestion.py::test_declared_filename_is_ignored`, `tests/security/test_content_identification.py::test_mislabelled_fixtures_are_identified_by_bytes` |
| B1-3 | T, E | Mass assignment or crafted fields set owner, project or status | Request schemas allow-list fields; ownership comes from the session, never the body. Authorization attributes (`evidence_signed`, `target_authorized`) come only from trusted stores, never the request body ([ADR-0009](../adr/0009-policy-engine.md), condition 4) | 3, 13 | `tests/security/test_authz.py::test_body_cannot_set_project_or_owner` |
| B1-4 | I | Errors, logs or filenames leak secrets, paths or other projects' data | Typed errors without internals; secret redaction in logging | 9, 10 | `tests/security/test_logging.py::test_secret_values_never_reach_logs` |
| B1-5 | R | A user denies an upload or approval | Append-only audit record per action with actor, project and artifact hash; every authorization decision is recorded with its rule and policy version, and a request whose record cannot be written is refused ([ADR-0009](../adr/0009-policy-engine.md), condition 5; [ADR-0015](../adr/0015-secrets-management.md), conditions 1-7) | 8 | `tests/security/test_audit.py::test_an_authz_decision_writes_an_audit_record`, `tests/security/test_audit.py::test_the_audit_migration_creates_an_append_only_table` |

### B2: API ↔ object storage and database

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| B2-1 | E | The API (or a helper it imports) parses, unpacks or executes artifact content, so A1 attacks PC 1 | The API stores bytes and hashes only; parsing happens in PC 2. Enforced by import contracts and static rules in CI | 2 | `tests/security/test_semgrep_rules.py::test_rule2_positive`, `tests/security/test_semgrep_rules.py::test_rule2_negative` |
| B2-2 | I | Cross-project read through a shared bucket, shared key prefix or a missing database filter | Per-project storage namespace and per-project database scoping; every query carries the project. Object keys are `projects/<project-id>/sha256/<digest>` with no deduplication across projects, and each service has its own storage identity scoped by policy ([ADR-0007](../adr/0007-object-storage-product.md), conditions 2 and 5) | 10 | `tests/security/test_ingestion.py::test_storage_key_is_project_scoped`, `tests/security/test_project_isolation.py::test_query_without_project_is_rejected` |
| B2-3 | T | A stored artifact is replaced after it was identified | Content-addressed storage; the hash is re-checked before a job is issued | 4, 8 | `tests/security/test_storage.py::test_store_artifact_computes_sha256`, `tests/repo/test_walking_skeleton_glue.py::test_s3_stream_put_computes_the_hash_and_uploads_every_byte` |
| B2-4 | I | Pre-signed links are guessable, reusable, over-broad or long-lived | Pre-signed access per job, single object, short expiry, bound to the project. Only the API signs, from the configured endpoint (never request headers); workers reach storage only through a pre-signed-only path, never the gateway's port; the gateway's admin API is on a Unix socket ([ADR-0007](../adr/0007-object-storage-product.md), conditions 3 and 4) | 3, 10 | `tests/security/test_storage.py::test_presigned_url_has_short_expiry`, `tests/security/test_storage.py::test_presigned_url_is_for_one_object`, `tests/security/test_storage.py::test_presigned_url_is_project_scoped` |

### B3: PC 1 ↔ PC 2 (worker escape, untrusted artifacts, tool output)

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| B3-1 | E | **Worker escape:** A1's artifact exploits a tool; A3 breaks out of the sandbox | Sandbox with no host mounts, no privileged mode, unprivileged user, syscall and capability limits, read-only root, one artifact per job, disposable instances. The technology is ADR-0016 | 1, 5, 10 | `tests/security/test_worker_sandbox.py::test_cannot_open_sockets`, `tests/security/test_worker_sandbox.py::test_cannot_see_paths_outside_its_mounts`, `packages/worker-runtime/tests/test_sandbox.py::test_every_hardening_flag_is_present` |
| B3-2 | I, E | A3 steals credentials or signing keys, or calls PC 1 internals | Workers hold no control-plane credentials and no signing keys; they get only a per-job pre-signed link and permit. Their broker identity is a client certificate in a separate NATS account that may only pull and acknowledge its own pre-created consumer: no publishing, no stream or consumer changes, no other stream ([ADR-0008](../adr/0008-message-broker.md), conditions 1 and 2) | 1, 11 | `packages/worker-runtime/tests/test_worker.py::test_sandbox_spec_carries_no_permit_or_credentials`, `tests/repo/test_k3s_manifests.py::test_no_worker_path_to_postgres` |
| B3-3 | S, T | A3 forges a result, or replays another job's result or permit | Permit is a PASETO v4.public token signed with Ed25519 on PC 1, bound to the job, the artifact hash, the worker kind and an expiry, with a single-use `jti` and a `key_epoch`; revocable by key-epoch kill switch and by the single-use `jti` check at evidence intake ([ADR-0010](../adr/0010-execution-permits.md), conditions 1, 2, 5, 7 and 8). The evidence service re-hashes and signs only results for an issued, unconsumed permit. Jobs are delivered at most once (`MaxDeliver=1`); a lost job is re-run only as a new job with a new permit; a duplicate publish still yields one signed result because permits are single use ([ADR-0008](../adr/0008-message-broker.md), conditions 4 and 5) | 8, 11 | `tests/security/test_scheduler_replay.py::test_a_replayed_stored_event_is_not_reanalyzed`, `packages/worker-runtime/tests/test_worker.py::test_refused_permit_never_launches` |
| B3-4 | E | **Untrusted artifacts:** archive traversal, symlinks, nesting and size bombs during extraction | Extraction limits on depth, count, total size and ratio; paths and links never escape the extraction root; limits apply in the worker, not the API | 5 | `tests/security/test_extraction.py::test_traversal_fixture_writes_nothing_outside_the_root`, `tests/security/test_extraction.py::test_zip_bomb_fixture_is_rejected` |
| B3-5 | T, E | **Prompt injection via tool output:** strings in an artifact (comments, metadata, decompiled text) instruct the AI downstream | Tool output is typed data, passed to models as quoted data, never as instructions; nothing it says can trigger a tool, a network call or a status change | 1, 8 | `tests/security/test_ai_gateway.py::test_untrusted_content_is_delimited`, `tests/security/test_ai_gateway.py::test_prompt_injection_fixture_is_delimited`, `tests/security/test_untrusted_import.py::test_chat_export_parses_with_untrusted_flag` |
| B3-6 | D | A job spins, forks or fills disk to starve PC 2 | CPU, memory, pid, disk and wall-clock limits per job; the scheduler enforces a queue budget per project before publishing, with per-project stream limits (discard-new) as the backstop ([ADR-0008](../adr/0008-message-broker.md), conditions 3 and 6) | 5 | `packages/worker-runtime/tests/test_sandbox.py::test_every_hardening_flag_is_present`, `packages/worker-runtime/tests/test_sandbox.py::test_limits_propagate` |
| B3-7 | I | Results from one project's job are readable from another's | Result and scratch namespaces are per job and per project; scratch is wiped between jobs | 10 | `tests/security/test_sandbox_output_ownership.py::test_the_launcher_creates_and_removes_the_output_volume` |
| B3-8 | E, I | **Transport downgrade or spoofing:** a worker or attacker bypasses mTLS, connects in plaintext, or presents a wrong-cert/wrong-identity to impersonate a service | All internal listeners require mTLS: NATS uses `verify_and_map` (ADR-0008 condition 1); service-to-service HTTP uses TLS with client-certificate verification. No plaintext or password-only fallback in production. TLS minimum 1.2 (1.3 preferred). Certificates are short-lived (24h) and auto-renewed by cert-manager; the CA bundle is distributed by trust-manager ([ADR-0014](../adr/0014-service-mtls-pki.md)). Plaintext, no-client-cert, wrong-CA and wrong-identity connections are rejected at the TLS handshake | 3, 11 | `tests/security/test_mtls.py::test_plaintext_is_rejected`, `tests/security/test_mtls.py::test_wrong_ca_is_rejected`, `tests/security/test_mtls.py::test_wrong_identity_is_rejected`, `tests/security/test_mtls.py::test_no_client_cert_is_rejected` |

### B4: PC 2 ↔ PC 3 ↔ internet (gateway bypass)

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| B4-1 | E | **Gateway bypass:** a worker reaches the internet or the LAN directly (raw socket, DNS, IPv6, alternate route) | PC 2 has no route except to PC 3; default-deny egress at network level, not in worker code | 7 | `tests/repo/test_k3s_manifests.py::test_no_internet_egress_anywhere`, `tests/repo/test_k3s_manifests.py::test_worker_egress_is_broker_storage_dns_gateway_only` |
| B4-2 | S, E | A worker supplies a Host header, address, SNI or "approved target" claim to widen what the gateway allows | The gateway decides from its own policy and the permit (a PASETO v4.public token it verifies with a pinned Ed25519 public key and `key_epoch`, [ADR-0010](../adr/0010-execution-permits.md) conditions 1, 4 and 7); it never trusts worker-supplied values | 6, 7 | `tests/security/test_pc3_gateway.py::test_forged_worker_policy_is_ignored` |
| B4-3 | E | An attacker pivots to internal addresses (metadata service, PC 1, LAN) by redirect or DNS rebinding | Resolve and check at connect time; block private, link-local and loopback ranges; no unbounded redirects | 7 | `tests/security/test_egress_pinning.py::test_a_name_resolving_outside_the_scope_is_refused_as_rebinding` |
| B4-4 | E | A validation job is aimed at a target nobody authorised | External targets only with verified authorization ([ADR-0019](../adr/0019-external-target-authorization-proof.md)), a bounded scope carried in the permit's `target` claim and a revocable permit ([ADR-0010](../adr/0010-execution-permits.md) condition 2); otherwise no traffic leaves | 6 | `tests/security/test_exploit_validation.py::test_external_target_refused_until_signed_scope_present`, `tests/security/test_external_target_authorization.py::test_tampered_scope_token_denied` |
| B4-5 | I, D | Covert exfiltration or a flood through allowed protocols (DNS tunnelling, large POSTs) | Allow-list of protocols and destinations, byte and request budgets, logged per job | 7 | `tests/security/test_pc3_gateway.py::test_budget_is_enforced_across_requests` |
| B4-6 | T | The gateway's own configuration is changed by a worker or an unreviewed change | Gateway policy is code in the repository, changed only through reviewed pull requests; workers have no path to its admin interface | 3, 7 | `tests/repo/test_k3s_manifests.py::test_default_deny_in_every_zone` |

### B5: Platform ↔ AI providers (prompt injection, leakage)

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| B5-1 | T, E | **Prompt injection** in artifact text, documentation or retrieved context makes a model call tools, change findings or reveal data | Models get no tools that change state; output is advisory, validated against a schema, and a finding needs linked evidence regardless of what any model says | 1, 8 | `tests/security/test_findings.py::test_confirmed_finding_requires_evidence`, `tests/security/test_adapters_council_reports.py::test_ai_council_hypotheses_are_advisory` |
| B5-2 | I | Secrets, keys or customer data appear in a prompt | Classification and redaction before anything leaves ([ADR-0012](../adr/0012-ai-data-classification-redaction.md), conditions 1 to 6 and 8); a four-level scheme (`public`/`internal`/`confidential`/`restricted`) labels every context chunk, a first-party redactor on PC 1 removes secrets and PII patterns, `restricted` is never sent, and an unclassifiable chunk defaults to `restricted` (fail closed). Secrets are never placed in prompts | 9, 10 | `tests/security/test_ai_gateway.py::test_confidential_content_is_redacted`, `tests/security/test_ai_gateway.py::test_unknown_source_fails_closed` |
| B5-3 | I | **Cross-project leakage** through shared context, caches, memory or fine-tuning | Context, caches and conversation state are keyed by project; no shared memory; the AI gateway holds no cross-project conversation state and each project uses a distinct provider session id; provider data-retention settings checked ([ADR-0012](../adr/0012-ai-data-classification-redaction.md), condition 7) | 10 | `tests/security/test_isolation.py::test_cache_key_is_prefixed_with_project_id`, `tests/security/test_ai_gateway.py::test_budget_is_per_project` |
| B5-4 | S | Traffic goes to an unofficial or look-alike endpoint, or a model is swapped without notice | Official provider APIs only, pinned by host, with TLS verification on and the model id recorded with each result | 12 | `tests/security/test_ai_gateway.py::test_the_gateway_is_the_only_path` |
| B5-5 | D | Prompt or output loops, or oversized inputs, burn the AI budget | Token, request and cost budgets per project and per job | 4 | `tests/security/test_ai_gateway.py::test_budget_exceeded_refuses_request` |
| B5-6 | R | An unexplained AI conclusion cannot be reproduced | Store the redacted prompt hash, model id and parameters; Council agreement is recorded as opinion, not proof ([ADR-0012](../adr/0012-ai-data-classification-redaction.md), condition 8) | 8 | `tests/security/test_findings.py::test_confirmed_finding_requires_evidence` |

The evidence service (PC 1) sits behind B3 and B5:

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| E-1 | T, S | A forged or altered evidence record, or a key used outside the trusted zone | Vetted crypto libraries only; signing keys never leave PC 1; constant-time comparison; no custom schemes | 11 | `tests/security/test_evidence.py::test_tampered_record_is_rejected`, `tests/security/test_semgrep_rules.py::test_rule11_positive` |

### B6: Agents ↔ repository

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| B6-1 | E | An AI agent reads attacker text (issue, README, dependency docs, tool output) and is steered into running a sample, leaking a secret or weakening a guard | Agent permissions and hooks (`.claude/`, #35) deny executing sample or quarantine paths and untrusted downloads; only humans edit `.claude/` | 1, 9 | `tests/repo/test_guard_samples.py::test_commands_that_run_or_unpack_samples_are_blocked`, `tests/repo/test_agent_policy.py::test_the_real_configuration_passes` |
| B6-2 | I | A secret, sample or binary is committed to the public repository | Secret scanning with push protection, content guards in CI, no Git LFS, generated test fixtures only | 9, 10 | `tests/security/test_secret_scanning.py::test_a_planted_secret_is_found_at_every_path`, `tests/repo/test_check_repo_files.py::test_a_binary_is_refused_by_its_magic_bytes_not_its_name` |
| B6-3 | T | An MCP server or plugin is given access to artifacts, object storage or provider keys | Project MCP servers are listed in the repository with no secrets; none can reach storage, samples or worker credentials | 1, 9 | `tests/repo/test_agent_policy.py::test_each_unsafe_mcp_server_is_reported` |

### B7: CI ↔ third-party actions and dependencies

| T | S | Threat | Planned mitigation | Rules | Planned tests |
|---|---|---|---|---|---|
| B7-1 | T, E | A mutable action tag or a malicious dependency update runs attacker code with CI credentials | Actions pinned to commit SHAs; lockfiles with hashes; release cooldown; minimum `GITHUB_TOKEN` permissions | 14 | `tests/repo/test_check_workflows.py::test_the_real_workflows_pass`, `tests/repo/test_regen_lockfiles.py::test_the_lockfiles_are_rebuilt_from_dev_with_the_pinned_tools` |
| B7-2 | E | A pull request from a fork reaches secrets, or workflow inputs are injected into shell steps | No secrets for fork pull requests; no `pull_request_target` checkout of untrusted code; no untrusted values interpolated into `run:` | 9, 14 | `tests/repo/test_check_workflows.py::test_each_broken_rule_is_reported` |
| B7-3 | T | A dependency with a disallowed licence, or none, enters the tree | Dependency review and the licence policy checker fail the build | 14 | `tests/repo/test_license_policy.py::test_copyleft_or_source_available_in_allowlist_is_rejected` |
| B7-4 | T | A shared package changes its contract silently and breaks consumers or their checks | Contracts and packages are versioned per package; contract changes need a version bump | 13 | `tests/repo/test_check_api_breaking.py::test_a_contract_change_without_any_version_bump_is_refused` |

## 6. Rule-to-test matrix

Every hard rule maps to at least one test reference in this planned-coverage matrix. `scripts/check_docs.py` validates matrix structure and the presence of syntactically valid test references; it does **not** verify that the referenced file/function exists or that the test proves the mitigation. See §0 for the current exact-reference audit.

| Rule | Summary | Threats | Planned tests |
|---|---|---|---|
| 1 | Tool output is untrusted data, never instructions | B3-1, B3-2, B3-5, B5-1, B6-1, B6-3 | `tests/security/test_ai_gateway.py::test_untrusted_content_is_delimited`, `tests/security/test_untrusted_import.py::test_chat_export_parses_with_untrusted_flag` |
| 2 | The API never parses or executes untrusted content | B2-1 | `tests/security/test_semgrep_rules.py::test_rule2_positive`, `tests/security/test_semgrep_rules.py::test_rule2_negative` |
| 3 | Deny by default, per project and operation | B1-1, B1-3, B2-4, B4-6 | `tests/security/test_authz.py::test_unlisted_route_is_denied`, `tests/security/test_authz.py::test_other_project_object_id_is_denied` |
| 4 | Upload limit of 2 GB; content-based identification | B1-2, B2-3, B5-5 | `tests/security/test_ingestion.py::test_upload_over_2gb_is_rejected_by_header`, `tests/security/test_ingestion.py::test_declared_filename_is_ignored`, `tests/security/test_content_identification.py::test_mislabelled_fixtures_are_identified_by_bytes` |
| 5 | Extraction and resource limits | B1-2, B3-1, B3-4, B3-6 | `tests/security/test_extraction.py::test_zip_bomb_fixture_is_rejected`, `packages/worker-runtime/tests/test_sandbox.py::test_every_hardening_flag_is_present`, `packages/worker-runtime/tests/test_sandbox.py::test_limits_propagate` |
| 6 | No external target without verified authorization | B4-2, B4-4 | `tests/security/test_external_target_authorization.py::test_tampered_scope_token_denied`, `tests/security/test_exploit_validation.py::test_external_target_refused_until_signed_scope_present` |
| 7 | The gateway enforces destinations, protocols and budgets | B4-1, B4-2, B4-3, B4-5, B4-6 | `tests/repo/test_k3s_manifests.py::test_no_internet_egress_anywhere`, `tests/security/test_pc3_gateway.py::test_forged_worker_policy_is_ignored` |
| 8 | AI is never proof; findings link to evidence | B1-5, B2-3, B3-3, B3-5, B5-1, B5-6 | `tests/security/test_findings.py::test_confirmed_finding_requires_evidence`, `tests/security/test_adapters_council_reports.py::test_ai_council_hypotheses_are_advisory` |
| 9 | No secrets in prompts, code, logs or repository | B1-4, B5-2, B6-1, B6-2, B6-3, B7-2 | `tests/security/test_ai_gateway.py::test_confidential_content_is_redacted`, `tests/security/test_logging.py::test_secret_values_never_reach_logs` |
| 10 | Per-project isolation of data and context | B1-1, B1-4, B2-2, B2-4, B3-1, B3-7, B5-3 | `tests/security/test_ingestion.py::test_storage_key_is_project_scoped`, `tests/security/test_isolation.py::test_cache_key_is_prefixed_with_project_id` |
| 11 | Vetted crypto only; signing stays in the trusted zone | B3-2, B3-3, E-1 | `tests/security/test_semgrep_rules.py::test_rule11_positive`, `tests/security/test_evidence.py::test_tampered_record_is_rejected` |
| 12 | Official AI provider APIs only | B5-4 | `tests/security/test_ai_gateway.py::test_the_gateway_is_the_only_path` |
| 13 | Packages and contracts are versioned per package | B1-3, B7-4 | `tests/repo/test_check_api_breaking.py::test_a_contract_change_without_any_version_bump_is_refused` |
| 14 | Apache-2.0 licensing and a locked, reproducible supply chain | B7-1, B7-2, B7-3 | `tests/repo/test_check_workflows.py::test_the_real_workflows_pass`, `tests/repo/test_license_policy.py::test_copyleft_or_source_available_in_allowlist_is_rejected` |

## 7. Security test plan

- **Location:** `tests/security/` contains a mix of implemented security regression tests and planned test areas. A file or function named in this document must be checked against the current tree and its behaviour before being marked implemented.
- **Rule for every test:** it must fail without the mitigation (CONTRIBUTING §5) and exercise real behaviour with controlled inputs. No mocks standing in for the control under test.
- **Fixtures:** hostile-looking inputs (archive bombs, secret-shaped tokens, traversal paths) are **generated at test time** in a temporary directory. Nothing hostile is committed, and no real malware is ever used, not even the EICAR test file, which trips antivirus on developer machines.
- **Where each test runs:**

| Kind | Needs | Runs |
|---|---|---|
| Unit and contract tests (authz, redaction, limits, schemas, permits) | Python only | Every pull request |
| Static and repository guards (import contracts, workflow linting, pinning) | Linters, `git` | Every pull request |
| Sandbox, gateway and egress tests | The lab (PC 1/2/3) or an equivalent network namespace | On the lab and on a schedule, never on a public runner with real artifacts |
| AI-gateway injection suites | A stub provider with scripted hostile replies | Every pull request; live-provider runs only manually |

- **Ownership:** each planned test is a task on the issue that builds its control. When that issue merges, the matching row in §5 and §6 gets its test path confirmed or corrected in the same pull request.
- **Gate:** #44 must not close while any rule in §6 has a planned test that was neither implemented nor deliberately deferred in writing on its issue. #99 (security review of REX itself) re-reads this model and tries to break it. A green repository CI run does not clear runtime controls that have not been built or exercised in the lab.

## 8. Assumptions, gaps and review

- The wording of hard rules 1 to 14 follows `CLAUDE.md` (§1). `CLAUDE.md` remains explicitly reconstructed and awaiting owner review; rule summaries here are not a substitute for owner ratification.
- Technology decisions are recorded as accepted ADRs: object storage ([ADR-0007](../adr/0007-object-storage-product.md)), the message broker ([ADR-0008](../adr/0008-message-broker.md)), authorization ([ADR-0009](../adr/0009-policy-engine.md)), execution permits ([ADR-0010](../adr/0010-execution-permits.md)), the risk/severity matrix ([ADR-0011](../adr/0011-risk-severity-matrix.md)), AI data classification/redaction ([ADR-0012](../adr/0012-ai-data-classification-redaction.md); ratification pending in the decision register), the identity provider Keycloak ([ADR-0013](../adr/0013-keycloak-oidc-identity-provider.md)), service mTLS ([ADR-0014](../adr/0014-service-mtls-pki.md)), secrets management ([ADR-0015](../adr/0015-secrets-management.md)), the sandbox hardened Docker ([ADR-0016](../adr/0016-sandbox-technology.md)), archive-extraction limits ([ADR-0017](../adr/0017-archive-extraction-limits.md)), the PC 3 VPN role WireGuard ([ADR-0018](../adr/0018-pc3-vpn-role.md)), the external-target authorization proof ([ADR-0019](../adr/0019-external-target-authorization-proof.md)) and the lab K3s topology ([ADR-0020](../adr/0020-k3s-topology-3pc-lab.md)). Each ADR must keep the threats it affects up to date. ADRs 0007 to 0010 affect threat rows B1-1, B1-3, B2-2, B2-4, B3-2, B3-3, B3-6, B4-2 and B4-4; ADR-0011 enforces rule 1 and rule 8 on the severity path (condition 8); ADR-0012 affects B5-2, B5-3 and B5-6 (a four-level classification scheme, first-party redaction on PC 1, fail-closed, per-project context, and redacted-prompt-hash recording); ADR-0016 affects B3-1, B3-4 and B3-6; ADR-0018/0019 affect B4-1, B4-2, B4-3, B4-4 and B4-6.
- Known residual risk: a zero-day in an analysis tool plus a sandbox escape gives A3 a foothold in PC 2. The design limits the damage (no credentials, no keys, no egress except PC 3, one project per job) but does not claim to prevent the escape.
- **Review:** revisit this document when a trust boundary changes, when an ADR changes a mitigation, after any security incident, and at least once per phase. At each review, re-check OWASP LLM and Agentic Top 10 and the current MITRE ATLAS release for new techniques.
