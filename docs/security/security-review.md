# REX security review and triage register

**Review:** #99 — Security review of REX itself  
**Reviewed:** 2026-12-08  
**Baseline:** `dev` at the time of review; README update from PR #167 is merged  
**Disposition:** Review completed at source/documentation level. Production readiness remains blocked.

> **AI is a helper, never proof. Evidence is proof.** This review follows the same rule: a design statement, test name, CI job, or passing repository guard is not proof of a runtime control unless the relevant implementation and behaviour are present and verified.

## Executive disposition

The repository has meaningful engineering and repository-security guardrails, including secret redaction in the logging pipeline, PostgreSQL row-level project isolation tests, secret scanning, dependency vulnerability scanning, dependency review, documentation/repository guards, and pull-request policy checks.

Those controls do **not** make REX a safe malware-analysis or production platform. The repository's own implementation status documents that artifact ingestion, the worker runtime/sandbox, the PC 3 gateway, execution-permit enforcement, the signed-evidence lifecycle, and the AI gateway are not yet delivered operational capabilities.

No confirmed exploitable runtime vulnerability was established by this source-level review. That is a bounded statement, not a clean bill of health: no dynamic test of a deployed REX environment or external automated security scan was completed.

**Risk decision:** the current gaps are accepted only as explicit development-stage limitations under the restrictions in [Accepted development-stage risks](#5-accepted-development-stage-risks). They are **not accepted for production**, customer data, hostile artifact execution, or external-target testing. **Production readiness remains blocked.**

## 1. Scope and method

### Included

- `README.md`, `CLAUDE.md`, `CONTRIBUTING.md`, architecture/security documentation and ADR references.
- `docs/security/threat-model.md` and its rule-to-test matrix.
- Existing security test examples, including logging redaction and PostgreSQL row-level project isolation.
- CI workflow structure and source for repository guards, PR policy and the required `CI passed` aggregation.
- Current repository implementation-status statements and issue dependencies relevant to #99.

### Not performed

- No runtime deployment or lab environment was available for this review.
- No hostile artifacts, malware, archives, binaries or exploit samples were executed or unpacked.
- No penetration test, dynamic application test, network-isolation test, sandbox escape test, or production configuration review was performed.
- The connected Daybreak Defense Factory scanner returned **access denied**. Therefore no Daybreak scan result, severity summary, or “clean scan” claim is made.
- No live AI-provider prompt-injection test or external-target validation was run.

### Evidence standard

A control is called **verified repository control** only where the current source/test/CI configuration supports that narrow claim. A control described only in a threat model, ADR, README, diagram, or issue remains **planned/unimplemented** unless its implementation and test evidence are independently present.

## 2. Severity and disposition vocabulary

| Severity | Meaning in this review |
|---|---|
| Critical | Missing trust boundary or control that blocks safe hostile-artifact execution or production use |
| High | Important security control or assurance gap; blocks production readiness |
| Medium | Documentation, test traceability, governance or defence-in-depth gap |
| Low | Review limitation or follow-up that does not itself establish a vulnerability |

| Disposition | Meaning |
|---|---|
| Fixed in this PR | Documentation or regression-test defect corrected by this change |
| Verified (limited) | Source/test/CI evidence supports the stated narrow control |
| Open — implementation required | Architectural control is not delivered; tracked as a blocker/follow-up |
| Accepted — development only | Explicitly tolerated only within the restricted development scope below |
| Not assessed | Evidence or access was unavailable; no pass/fail conclusion |

## 3. Verified repository controls

These are limited, source-backed findings. They must not be generalized into claims that all REX security requirements are implemented.

| Control | Evidence reviewed | What this supports | What it does not prove |
|---|---|---|---|
| Logging secret redaction | `tests/security/test_logging.py` | Tests send generated secret-shaped values through the configured logging pipeline and check that values do not appear in output | Redaction of every secret format in every service, prompt or external sink |
| PostgreSQL project row-level isolation | `tests/security/test_project_isolation.py` | Tests exercise FORCE ROW LEVEL SECURITY, a non-owner/non-BYPASSRLS application role, project scoping and a missing-scope fail-closed case against PostgreSQL | Isolation in future storage, caches, workers, AI context or services not yet implemented |
| Secret scanning | `.github/workflows/ci.yml`, `scripts/gitleaks.py`, `docs/security/secret-scanning.md` | CI has a secret-scanning job; the workflow installs the pinned scanner and scans PR commits or the full history depending on event | That a secret can never be committed, that historic exposure has been remediated, or that every external store is scanned |
| Dependency vulnerability scanning | `.github/workflows/ci.yml`, `scripts/osv_scanner.py`, `docs/security/dependency-scanning.md` | CI runs the configured locked-dependency vulnerability check | Runtime exploitability, transitive code behaviour, or absence of vulnerabilities outside the scanned lockfiles |
| Dependency review and licence policy | `.github/workflows/ci.yml`, `.github/dependency-review-config.yml`, repository guards | Pull requests run dependency review; repository guards check documented dependency/licence policy | Runtime supply-chain integrity after deployment |
| Repository and PR policy | `scripts/check_pr_policy.py`, `scripts/check_docs.py`, `scripts/ci_passed.py`, `.github/workflows/ci.yml` | CI checks documentation structure, agent-config approval links, presence of a changed security test for security-labelled PRs, and the aggregate required check | Protection from a malicious approved change, runtime isolation, or correctness of every policy implementation |
| Default API authorization | Reference API source and README implementation-status section | The reference API defaults to a deny-all authorizer | A complete identity provider, production authorization model or authorization coverage across future routes |

The CI workflow defines the required `CI passed` aggregate and treats skipped guard jobs as failures. A green run is evidence only for the jobs that ran on that commit and their configured scope. The current base-branch run recorded before this PR is available at [GitHub Actions run 47924127317](https://github.com/affan80/REX/actions/runs/47924127317); this is historical baseline evidence, not the result for this review PR.

## 4. Findings and triage

| ID | Severity | Finding | Evidence and classification | Disposition / follow-up |
|---|---|---|---|---|
| REX-SEC-01 | Medium | Threat model claimed no security tests existed | The opening statement in the v1 threat model was stale. The repository contains logging and PostgreSQL isolation security tests, plus repository/CI security checks. This is a documentation defect, not a newly discovered runtime vulnerability. | **Fixed in this PR.** The threat model now distinguishes implemented inventory from planned coverage. |
| REX-SEC-02 | High | Threat-model test references overstate traceability | An exact path-and-function-name comparison found 2 exact matches among 52 distinct references in the original matrix. The docs guard checks matrix structure and syntactic references; it does not resolve every referenced test or prove behavioural coverage. This is a test-plan/documentation gap, not proof that all other controls are vulnerable. | **Open — coverage follow-up.** The owning implementation issues must add real tests and reconcile the matrix. Do not count the matrix as coverage. |
| REX-SEC-03 | Critical | Worker sandbox and hostile-artifact isolation are not operational | README implementation status identifies workers and the sandbox as placeholders/planned. No deployed sandbox profile or lab escape test was established in this review. | **Open — implementation required.** Sandbox decision/follow-up is tracked by ADR/decision issue #6. No hostile artifact execution until implemented and validated. |
| REX-SEC-04 | Critical | PC 3 gateway and enforced worker egress are not operational | The PC 3 deployment is a placeholder/planned. No network namespace or deployed gateway evidence was available; the threat-model rows describe desired controls only. | **Open — implementation required.** Gateway/VPN decision is tracked by #9; external-target authorization by #13. No external-target testing until network enforcement and authorization are validated. |
| REX-SEC-05 | High | Execution permits and authoritative evidence signing are not delivered end-to-end | The target design specifies job-bound, short-lived, single-use permits and PC 1 evidence signing, but the README lists execution-permit enforcement and signed evidence lifecycle as outstanding. | **Open — implementation required.** Follow execution-permit signing/revocation decision #8 and the evidence/worker implementation sequence. |
| REX-SEC-06 | High | AI gateway and project-scoped prompt/data controls are not operational | The AI gateway is a placeholder; the README lists provider integration and AI workflows as planned. The threat-model controls for prompt injection, classification, redaction and project-isolated context are not proof of an implemented gateway. | **Open — implementation required.** Follow AI data-classification/redaction decision #12 and require adversarial tests before enabling provider traffic. |
| REX-SEC-07 | Medium | Hard-rule text remains reconstructed pending owner ratification | `CLAUDE.md` explicitly says its project context and hard-rule wording are reconstructed and awaiting owner review. | **Open — governance follow-up.** Owner must confirm or replace the reconstructed source text. This review aligns the threat model to the current file; it does not claim ratification. |
| REX-SEC-08 | Low | External automated security scan unavailable | Daybreak scanner access returned access denied. No automated scan findings were available to triage. | **Not assessed.** Re-run when access is restored; this review does not claim a clean scan. |

### Triage summary

- **Documentation defect:** REX-SEC-01 is corrected in this PR.
- **Coverage/traceability gap:** REX-SEC-02 remains a follow-up; planned references must be reconciled as implementation issues land.
- **Production blockers:** REX-SEC-03 through REX-SEC-06 remain open and block production readiness.
- **Governance:** REX-SEC-07 requires owner confirmation.
- **Tooling limitation:** REX-SEC-08 is not assessed due to access denial.

## Unimplemented architectural controls

The following controls are design requirements, not deployed protections in the current repository:

- **Artifact execution boundary:** isolated workers, selected sandbox technology, per-job disposable execution and resource enforcement.
- **Network boundary:** PC 3 gateway, network-level default-deny egress, destination validation and traffic budgets.
- **Job/evidence trust:** worker identity, single-use execution-permit verification, authoritative evidence re-hashing and signing.
- **AI boundary:** implemented AI gateway, fail-closed data classification/redaction, project-isolated context and adversarial prompt-injection tests.

These remain production blockers. The detailed finding IDs, evidence and follow-ups are in §4; this section exists to make the implementation gap explicit and easy to discover.

## 5. Accepted development-stage risks

The repository owner approved Approach A and the following bounded risk disposition for issue #99:

1. The current project may continue as a **non-production development repository** while the trust-boundary implementation work remains incomplete.
2. The current reference API and local development stack may be used only with synthetic/non-sensitive development data and ordinary application tests.
3. No user may treat the current repository as a malware-analysis sandbox, execute or unpack hostile artifacts on a host, run untrusted samples through the platform, or use it for customer/production data.
4. No external-target validation may be run until target authorization, execution permits and gateway enforcement are implemented and independently tested.
5. CI guardrails are not a substitute for the missing runtime boundaries.

These are accepted development-stage limitations, **not accepted production risks**. The acceptance expires before any production deployment, customer-data processing, hostile-artifact execution, or external-target testing. Those uses remain blocked until the relevant controls are implemented, tested in the intended lab topology, documented, and independently reviewed.

## 6. Production-readiness exit criteria

Before REX can be represented as production-ready or used to process hostile/customer artifacts, the project must provide evidence for all of the following:

- A selected and deployed sandbox with least privilege, no host secrets, per-job isolation, bounded resources and tested escape containment.
- A worker identity and job/permit protocol that prevents privilege escalation, cross-job access and replay.
- A deployed PC 3 gateway with network-level default-deny egress, destination validation at connection time, DNS/IPv4/IPv6 coverage, redirect protections and traffic budgets.
- Verified external-target authorization and revocation before any validation traffic is emitted.
- A PC 1 evidence service that re-hashes results, validates permits, signs authoritative records and rejects forged/replayed/altered results.
- An AI gateway with fail-closed classification/redaction, project isolation, constrained provider destinations, output validation and prompt-injection regression tests.
- Lab integration tests for the PC 1/PC 2/PC 3 topology, plus independent security review of the resulting implementation.
- A successful required CI run for the release candidate, dependency/secret scans, recovery evidence and the phase-5 validation gate.

A passing CI result alone does not satisfy these criteria.

## 7. Review limitations

This was a source-level and documentation review of the repository state, not a penetration test. The Daybreak scan could not run because access was denied. No runtime lab topology was available to validate sandbox, network, permit, signing or AI controls. Findings may change as the implementation evolves; absence of a confirmed exploit in this review must not be interpreted as proof of absence.

## 8. Re-review triggers

Revisit this register when any of the following occurs:

- A trust boundary, deployment topology, worker, gateway, evidence, identity or AI-provider path changes.
- An ADR affecting a mitigation is accepted or superseded.
- A security incident, suspected data leak, sandbox escape or CI/supply-chain compromise occurs.
- A new security test is implemented or an existing planned test is deferred.
- Before each phase gate and before any production/release-readiness decision.

The threat model's planned test matrix and this register must be reconciled in the same PR as the control implementation they describe.
