# REX Security Review Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reconcile REX's security threat model with implemented controls, publish an evidence-based triage register, and make the README accurately communicate the current security posture.

**Architecture:** This is a documentation-led security review. The threat model remains the target-boundary model; a separate review register records what source and CI currently verify, what is only designed, and what remains deferred. Small documentation-regression tests protect the risk-disposition language and prevent planned controls from being described as deployed.

**Tech Stack:** Markdown, Python 3.15, pytest, existing GitHub Actions CI and repository guards.

**Spec:** GitHub issue #99, `docs/security/threat-model.md`, `CLAUDE.md`, `CONTRIBUTING.md`, and the merged root README.

## Global Constraints

- Target branch is `dev`; one issue, one branch, one PR.
- Do not modify agent configuration, CI workflows, policy scripts, or security enforcement code.
- Do not run, unpack, or add hostile artifacts or binaries.
- A test name or design mitigation is not evidence of an implemented runtime control.
- Accepted residual risk is limited to non-production development; production readiness remains blocked.
- Do not claim the connected Daybreak scanner ran; its access was denied.
- The PR must include a changed `tests/security/test_*.py` file because it carries the `security` label.
- Never merge the author's own PR; obtain independent review and merge through the repository's required process.

## Review Focus

- Stale global claim that no security tests exist: pin with a regression test that checks the threat model's current inventory language.
- Planned controls mistaken for deployed protections: test explicit development-only / production-blocked disposition.
- Security findings conflated with architecture gaps: require each review entry to carry a controlled category and disposition.
- CI checks overstated as runtime security validation: README must distinguish repository guardrails from worker, gateway and evidence controls.
- Reconstructed hard-rule wording: align summaries to `CLAUDE.md` and retain its explicit awaiting-owner-review caveat.

---

### Task 1: Publish the review plan and reconcile the threat model

**Files:**
- Create: `docs/superpowers/plans/2026-12-08-rex-security-review.md`
- Modify: `docs/security/threat-model.md`

**Interfaces:**
- Consumes: current threat-boundary tables, hard rules 1–14 in `CLAUDE.md`, current security test tree, and current CI workflow.
- Produces: a threat model that labels target-design controls separately from implemented/verified controls and accurately describes the current security-test inventory.

- [ ] Step 1: Add the plan to issue #99 before coding and retain its owner-approval comment URL in the PR body.
- [ ] Step 2: Replace the stale opening statement claiming no security tests exist with an accurate statement that the threat model is a target design, with a mixed inventory of implemented tests and planned coverage.
- [ ] Step 3: Align the rule summaries with `CLAUDE.md` 1–14; state that `CLAUDE.md` itself remains reconstructed and awaiting owner review.
- [ ] Step 4: Mark every mitigation in the threat model as a design requirement unless implementation evidence is cited; do not imply the PC 1/2/3 topology, sandbox, gateway, permits, evidence signing, or AI gateway is operational.
- [ ] Step 5: Keep the Rule-to-test matrix structure intact for `scripts/check_docs.py`; change its heading/description so the matrix is explicitly a planned coverage map, not proof of present test coverage.
- [ ] Step 6: Add a current-inventory note listing verified examples (logging redaction, PostgreSQL row-level project isolation, secret scanning, dependency scanning and PR policy) and stating that the named references must be verified individually before they are treated as implemented.

### Task 2: Create the security review and triage register

**Files:**
- Create: `docs/security/security-review.md`

**Interfaces:**
- Consumes: source inspection, README implementation status, threat model, CI workflow, test paths and the scanner-access limitation.
- Produces: stable finding IDs with category, severity, status, evidence, disposition and follow-up.

- [ ] Step 1: Record scope, review date, method, source refs and explicit limitations (GitHub source review only; Daybreak scan unavailable).
- [ ] Step 2: Record the stale threat-model assertion and test-reference mismatch as documentation/coverage findings, not runtime vulnerabilities.
- [ ] Step 3: Record the actual repository/CI controls verified from source and identify their limits.
- [ ] Step 4: Record missing sandbox, worker isolation, gateway enforcement, permit verification, evidence signing and AI-boundary controls as unimplemented architectural controls; link existing roadmap/implementation issues only when verified.
- [ ] Step 5: Define accepted development-stage risks and non-negotiable production blockers. Do not accept any of these risks for production or customer data.
- [ ] Step 6: Provide a retest/review trigger list and a triage table with no unsupported claims.

### Task 3: Add documentation regression tests

**Files:**
- Create: `tests/security/test_security_review_document.py`

**Interfaces:**
- Consumes: `docs/security/threat-model.md` and `docs/security/security-review.md`.
- Produces: fast tests that protect the review's classification and risk boundary.

- [ ] Step 1: Add a test that rejects the obsolete statement that no security tests exist in `tests/security/`.
- [ ] Step 2: Add a test that requires the security review to state that production readiness is blocked and accepted residual risk is development-only.
- [ ] Step 3: Add a test that requires the review to distinguish implemented controls, unimplemented controls and unavailable scanner coverage.
- [ ] Step 4: Run the targeted test and confirm it passes after the docs are updated; the repository CI remains the authoritative execution record.

### Task 4: Update the README

**Files:**
- Modify: `README.md`

**Interfaces:**
- Consumes: review register and corrected threat model.
- Produces: security section and documentation index links that communicate the current posture without overstating readiness.

- [ ] Step 1: Add the security review to the relevant security reporting/documentation links.
- [ ] Step 2: Clarify that repository CI proves only the checks it runs; it does not validate the unimplemented runtime sandbox, gateway, permits, evidence-signing or AI controls.
- [ ] Step 3: Preserve the existing explicit warning that REX is not a production malware-analysis environment.

### Task 5: Verify and report

**Files:**
- No CI workflow or enforcement-script changes.

**Interfaces:**
- Consumes: PR checks and GitHub Actions run evidence.
- Produces: acceptance-criteria evidence on issue #99.

- [ ] Step 1: Confirm relative Markdown links and `just guards`.
- [ ] Step 2: Confirm the security PR policy sees a changed `tests/security/test_*.py` file and the owner approval comment on issue #99.
- [ ] Step 3: Verify the required `CI passed` status and all applicable jobs; investigate and fix failures rather than treating skipped guards as success.
- [ ] Step 4: Report unavailable scanner coverage plainly.
- [ ] Step 5: Request independent review. Do not self-merge; close #99 only after merge and evidence for both acceptance criteria.

## Self-Review

- **Coverage:** both acceptance criteria are addressed by threat-model revision and triage register, with README and regression tests supporting the evidence.
- **Step granularity:** each task has bounded file ownership and observable output; no runtime control is implied.
- **Type consistency:** no new runtime interfaces or schemas are introduced.
- **Review focus:** all five documented failure modes are pinned to a task and a check.
- **Proportion:** the plan is limited to the issue's review/documentation scope; implementation of separate trust-boundary subsystems remains out of scope.
