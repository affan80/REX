---
status: accepted
date: 2026-12-06
decision-makers: affan80 (Tier B, security-critical decision taken by the owner in person on 2026-12-06 after the research, local benchmarks, three judges and an adversarial critic below; no ratification is pending; the owner can reverse it with a superseding ADR)
issue: "#7"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Authorize with a typed, deny-by-default decision table in Python behind one decide() interface, with Cedar as the named upgrade

## Context and Problem Statement

Every sensitive operation in REX must be authorized on the server, **per project and per operation, denying by
default** (hard rule 3; #46). Roles are per project (for example viewer, analyst, owner), and some operations also depend
on attributes: a finding is published only with signed evidence, an external job only with verified authorization, and an
archived project takes no writes. The API runs on PC 1 and checks this on every request
([architecture overview](../architecture/overview.md)). The policy engine was an open decision (#7), with OPA, Cedar
and OpenFGA named as candidates. Which engine should REX use, and in what shape?

## Decision Drivers

* **Rule 3:** deny by default; an operation nobody listed is denied (#46,
  `tests/security/test_authz.py::test_unlisted_route_is_denied`).
* **Rule 10:** per-project isolation, with no shared cache or state that could leak one project's decision into another
  (`test_other_project_object_id_is_denied`). ADR-0004 already enforces project scope in PostgreSQL with row-level
  security.
* **#46:** every decision audited (actor, operation, project, policy version, result); policies as code in the
  repository; policy tests in CI.
* **Threat model B1-1, B1-3:** IDOR and mass assignment. The project and owner never come from the request body.
* **ADR-0004 (accepted):** Python 3.15. "Every compiled dependency must ship wheels for 3.15 on Linux x64, Linux arm64
  and macOS arm64", resolved with `--only-binary :all:` so that neither CI nor the image needs a compiler.
* **Rule 14:** licences on the allowlist ([dependency licences](../security/dependency-licenses.md)).
* **Sole maintainer on a 3-PC lab:** few moving parts, a patch cadence one person can keep, easy debugging of a wrong
  decision.
* **Called on every API request:** a decision must cost well under a millisecond.
* **Independent of the identity provider (#3, still open):** the engine takes the subject and its attributes as input.

## Considered Options

* Plain Python: a typed, deny-by-default decision table in the API, with no engine
* Cedar, in process through the `cedarpy` binding
* Open Policy Agent (OPA), as a REST sidecar on PC 1
* OpenFGA (relationship-based, server plus its own store)
* Cerbos (policy decision server)
* SpiceDB (relationship-based, server plus its own store)
* Casbin (`pycasbin`, in process)
* Permify (excluded: licence AGPL-3.0)
* Oso open-source library (excluded: archived on 2026-10-22, the successor is a hosted service)

## Decision Outcome

Chosen option: **"Plain Python: a typed, deny-by-default decision table behind one `decide()` interface"**, with
**Cedar as the named upgrade** and **OPA as the named fallback** for a separate policy server.

The owner took this decision in person on 2026-12-06. The three judges tied Cedar, OPA and plain Python at 11 out
of 15 (scores below). Cedar was proposed provisionally because it scored highest on security, the lens that counts most
in a security-critical decision. The adversarial critic then found a hard constraint: **Cedar cannot be adopted today without breaking ADR-0004**. `cedarpy` ships a Python 3.15
wheel only for Linux x86_64, and that release (4.12.2, wrapping Cedar 4.12.0) is affected by the High parser advisory
GHSA-m84h-6f26-p3p7, which is fixed in Cedar 4.13. No `cedarpy` artifact today meets both ADR-0004 and the advisory fix.
Plain Python adds no dependency, no licence and no process. For a policy of the size REX has now (the benchmark's
REX-shaped policy has three roles, six operations and a few attribute conditions; #46 defines the real operation set), a
closed, type-checked table gives the deny-by-default and typo safety that matter. Row-level
security in PostgreSQL stays the backstop for project isolation whatever decides. The `decide()` interface and its
conformance suite make a later move to Cedar a swap behind the same tests, not a rewrite.

The decision holds only with the **conditions** below. They are met in #46, in the same pull request as the code
(mapped under "Confirmation").

1. **One interface, one table.** Authorization goes through one pure function, `decide(subject, operation, project,
   attributes) -> Decision`. The `Decision` carries `allowed`, a `reason` code, the `rule_id` that decided it, and the
   `policy_version`. The rules live in one declarative table in one module, never spread across route handlers.
   `decide()` does no I/O and has no cache.
2. **Deny by default, by construction.**
   * **Typed inputs.** Operations, roles and reason codes are closed enums. Each operation's attributes are a frozen,
     typed model, never a free dictionary.
   * **Strict checking.** The policy package runs under `mypy` with `strict = true`, as a per-module override, because
     the repository's default is not strict. `assert_never` enforces exhaustiveness.
   * Each of these is a deny:
     * an operation with no table entry;
     * a subject with no role in the project;
     * an unknown subject;
     * a missing attribute;
     * any exception inside `decide()`.
   * **CI fails if:**
     * an API route neither declares its `Operation` nor appears on an explicit, reviewed allowlist of public routes
       (for example health, the login callback and the API document);
     * an `Operation` has no table entry.
3. **Deny rules win.** Deny rules, such as "an archived project takes no writes", are evaluated before allow rules. A
   deny rule that cannot be evaluated denies. (Cedar skips a policy that errors, so an erroring `forbid` stops
   blocking. This condition is what an adopted engine must also guarantee: its wrapper turns any error or diagnostic
   into a deny.)
4. **Per-project roles from PostgreSQL, trusted attributes only.**
   * **Roles:** the subject's role is loaded for this project only, in the request's own transaction (the one that
     sets `rex.project_id`, ADR-0004). It is never cached across requests or projects.
   * **Project:** comes from the route and the session, never the request body.
   * **Attributes** come only from trusted sources, never the request body:
     * `evidence_signed` from the evidence store (#57). Until #57 lands, operations that need it are denied.
     * `target_authorized` from the authorization proof (#13). Until #13 is accepted, operations that need it are
       denied.
5. **Durable audit, failing closed.** The API's authorization wrapper, not `decide()`, writes one append-only audit
   record per decision. It writes it to the audit log that #58 owns ("audit events for authz").
   * **The record holds:** actor, operation, project, `rule_id`, result and `policy_version`.
   * **The `policy_version`** is a SHA-256 over every module of the policy package, so every API replica's version is
     visible.
   * **Why REX writes it:** the engine itself keeps no log.
   * **When it is written:** for a mutating operation, in the same transaction.
   * **If the record cannot be written,** the request is refused, whether it is a read or a mutation (B1-5).
   * **Ordering:** #46 lands after #58's audit log exists.
6. **Two test layers.**
   * **(a) A conformance suite for `decide()`.** It is table-driven and walks every operation against every role, own
     project, another project and an archived project. It includes the 24 benchmark cases under "More Information".
     **Any engine that replaces the table must pass this suite unchanged.**
   * **(b) API-level tests in `tests/security/test_authz.py`.** These are the threat-model tests
     `test_unlisted_route_is_denied`, `test_other_project_object_id_is_denied` and
     `test_body_cannot_set_project_or_owner`. They run through the ASGI app against PostgreSQL with row-level security,
     because they exercise routes, object ids and request bodies, which `decide()` never sees.
7. **Policy changes are security changes.** A change to the policy module is labelled `security`, needs a test that
   fails without it, and gets the security review the build plan requires.
8. **Measured budget.**
   * **`decide()` alone:** a benchmark in `tests/performance` keeps it under 50 µs at p99. The benchmark runs serially
     under its own marker, not in the parallel run, so a busy CI runner does not make it flaky.
   * **The whole check:** #46 sets and records a p99 target, including the PostgreSQL role lookup and the audit write,
     as a pass/fail threshold.

**When to move to Cedar (the upgrade path).** The *need* comes first, and REX moves to Cedar when any of these holds:
* policies written by people other than the maintainers, for example custom roles per project;
* more than about ten attribute conditions;
* sharing between projects;
* a requirement for formal policy analysis.

The *precondition* is a `cedarpy` release that wraps Cedar 4.13 or later, ships cp315 (or abi3) wheels for all three
ADR-0004 platforms, and carries its Apache-2.0 licence in the distribution. The licence matters because its PyPI
licence field is empty. Check its classifiers with `scripts/check_licenses.py`. If the licence still reads as unknown,
add a per-package exception (`dependency-licenses.md`) or extend the checker; the existing `OVERRIDES` table only
covers a bare "BSD License" classifier.

If a trigger is met before a `cedarpy` release meets the precondition, the choice is between two routes, each a
superseding ADR:
* a superseding ADR-0004 that allows a pinned Rust toolchain to build the binding;
* the OPA fallback.

**When to use OPA (the fallback).** OPA is the fallback if REX needs a separate policy decision service, for example
one shared by services that are not written in Python. It is one Go binary, so ADR-0004's wheel rule does not apply. It
would need `opa check --schema` made mandatory in CI, so that a misspelled attribute fails instead of silently
denying, plus OPA 1.23.0 or later, and REX's own durable audit record. OPA's decision logs are not a guaranteed
trail.

### Consequences

* Good, because nothing is added to the supply chain: no dependency, no licence, no extra process, no advisories to
  track.
* Good, because a decision costs about 0.2 µs (M3 laptop benchmark) and keeps no state, so API replicas scale with no
  coordination, and roles are read fresh from PostgreSQL on every request.
* Good, because a wrong decision is debugged with ordinary Python tools, and the `rule_id` in the audit record says
  which rule decided it.
* Good, because the conformance suite turns any later engine change into a test-gated swap.
* Bad, because the rules are Python code. They have no formally proven semantics and no policy-analysis tool (Cedar
  has both), so the guarantees rest on the type checker, the exhaustive tests and review.
* Bad, because the table must stay small and declarative. If it grows into general code, the upgrade triggers above
  apply.
* Neutral, because list endpoints ("which artifacts can I see") are filtered in SQL by the membership join and
  row-level security. `decide()` authorizes the list operation once per project. This holds for any engine.

### Confirmation

* **Now (this pull request):**
  * this ADR and the regenerated index;
  * the threat-model and overview updates;
  * the new [decision register](../architecture/decision-register.md), linked from the build plan.
  `scripts/check_docs.py` (part of `just guards`) checks the ADR's name, number, status, date, index row and links.
* **#46 (authorization):** conditions 1 to 8, in the same pull request as the code. Both test layers of condition 6
  are the regression tests: they fail without the change. The CI check that every route
  declares an `Operation`, and the `tests/performance` budget, come with it.
* **#58 (audit log):** the audit store that condition 5 writes to.
* **#57 (evidence core) and #13 (authorization proof):** the trusted sources for `evidence_signed` and
  `target_authorized` (condition 4).
* **Reviewers** reject a policy change that adds I/O, a cache or a request-body attribute to `decide()`.

## Pros and Cons of the Options

Scores were given independently by three judges (security, operability, scalability; 1 to 5) from the facts and
benchmarks below.

| Option | Security | Operability | Scalability | Total |
|---|---|---|---|---|
| **Plain Python** | 3 | 5 | 3 | **11** |
| Cedar (`cedarpy`) | 4 | 2 | 5 | 11 |
| OPA (sidecar) | 3 | 4 | 4 | 11 |
| Cerbos | 3 | 3 | 3 | 9 |
| OpenFGA | 2 | 2 | 2 | 6 |
| SpiceDB | 2 | 1 | 3 | 6 |
| Casbin | 1 | 2 | 2 | 5 |

### Plain Python (chosen)

* Good, because it adds nothing to run, install, patch or licence, and it was the fastest option in the local
  benchmark (0.2 µs p50 on an M3 laptop).
* Good, because closed enums with `mypy --strict` and exhaustiveness checks catch a misspelled operation or attribute
  before it ships, like a policy schema would.
* Good, because roles are read from PostgreSQL in the request's transaction, so they are always consistent.
* Bad, because nothing proves the rules correct: an accidental allow is caught only by tests and review.
* Bad, because there is no separate policy language, so the table must be kept declarative by discipline (condition 1).
* Licence: none (first-party code, Apache-2.0).
* Security: no new attack surface. Row-level security remains the isolation backstop.

### Cedar, through `cedarpy`

* Good, because its semantics are formalised and proven in Lean: default deny, forbid overrides permit, and schema
  validation soundness. The Rust engine is differentially tested against that model. Cutler et al., OOPSLA 2024,
  measured 4 to 11 µs median.
* Good, because schema validation catches a misspelled attribute. In the local test, `validate_policies` rejected
  `context.evidence_signd`.
* Good, because it runs in process: 32 µs p50 and 42 µs p99 through `cedarpy` locally, with no network hop.
* Bad, because **it breaks ADR-0004 today**: `cedarpy` has a cp315 wheel only for Linux x86_64. The local install on
  macOS arm64 compiled it from source.
* Bad, because the current release, 4.12.2 (2026-10-14), wraps Cedar 4.12.0. That version is affected by
  GHSA-m84h-6f26-p3p7 (High 7.5, a parser allocation abort, fixed in 4.13). The binding's `main` pins Cedar 4.15.0
  but has not been released.
* Bad, because the binding is community-maintained ("not officially supported by AWS or the Cedar Policy team"). That
  is a bus-factor risk for a security-critical path. The fallback would be a fork, or a first-party PyO3 binding with
  REX-built wheels.
* Bad, because the SMT policy analysis (`symcc`) is reached only through the Rust CLI, not `cedarpy`.
* Licence: Apache-2.0 (engine 4.15.0, CNCF Sandbox). `cedarpy` is Apache-2.0 on GitHub, but its PyPI licence field is
  empty.
* Security: the strongest language guarantees. Policies would be trusted repository code, so the parser advisory
  is exploitable only if untrusted policy text reaches REX. Cedar skips an erroring policy, so a wrapper must deny on any diagnostic.

### OPA, as a REST sidecar

* Good, because it is a mature, CNCF-graduated, single Go binary (1.23.0), with `opa test --coverage` and
  `opa eval --explain`.
* Good, because ADR-0004's wheel rule does not apply to it.
* Bad, because deny is not built into the language: a policy needs `default allow := false`, and any matching `allow`
  rule grants access.
* Bad, because a misspelled attribute passes `opa check` silently unless `--schema` is given. In the local test,
  `opa check` accepted `input.context.evidence_signd`, and `opa check --schema` rejected it.
* Bad, because it adds a sidecar process (45 MB) and an HTTP hop of about 55 µs: 74 µs p50 and 182 µs p99 over
  loopback, against 15.7 µs for evaluation alone (`opa bench`).
* Bad, because of two High advisories in the past year:
  * GHSA-g2pf-6v5v-qcc8: unsigned bundles accepted despite signing being configured; fixed in 1.21.3;
  * GHSA-pf4h-74fx-87r6: a decimal-comparison authorization bypass; fixed in 1.20.1, with the advisory published 2.5
    months later.
* Bad, because decision logs have no delivery guarantee (events above a rate limit are dropped).
* Licence: Apache-2.0.
* Security: an extra local API whose policy-write endpoints must be locked down. There is no official in-process
  Python engine; `regorus` has no PyPI package.

### OpenFGA

* Good, because it is relationship-based (Zanzibar style), with CEL conditions for attributes, `fga model test`, and
  native "list what I can see".
* Bad, because it needs a server and its own store. Every membership change must be written to that store and to
  PostgreSQL, and the two can drift.
* Bad, because of 16 advisories in the past year, almost all about authorization correctness. About 5 involve its
  cache, including:
  * cache-key injection that poisons other requests' decisions;
  * authorization bypass through cached keys;
  * wrong results reused from the cache after a timeout (fixed in 1.23.0).

  A cache shared across projects is a direct rule 10 risk.
* Bad, because it was the slowest server locally: 169 µs p50 and 459 µs p99, on the development-only memory store.
  The SDK's classifiers stop at Python 3.14.
* Licence: Apache-2.0 (server 1.23.0, `openfga-sdk` 0.11.0).
* Security: the largest advisory record of the options for exactly the property REX needs.

### Cerbos

* Good, because it denies by default, uses YAML policies with CEL conditions and derived roles, and runs test suites
  with `cerbos compile`.
* Bad, because it is a separate server. The Python package is a client only, and the embedded PDP needs the commercial
  Cerbos Hub and is JavaScript only.
* Bad, because it sends telemetry by default (opt out with `CERBOS_NO_TELEMETRY=1`), is single-vendor, and its test
  runner reports no coverage.
* Licence: Apache-2.0 (0.58.0; Python client `cerbos` 0.16.1).
* Security: no published advisories, but an extra service and outbound telemetry to switch off.

### SpiceDB

* Good, because it is the strongest choice for relationship graphs at scale, with caveats for attributes and
  LookupResources for list filtering.
* Bad, because it needs a server, a datastore, and the same dual writes as OpenFGA. Production guidance centres on a
  Kubernetes operator.
* Bad, because a CONDITIONAL result must be treated as a deny, which is easy to get wrong. One of its 7 advisories this
  year was a caveated relation granting unconditional permission.
* Licence: Apache-2.0 (1.57.1; Python client `authzed` 1.25.0, classifiers stop at 3.14).
* Security: an extra service and store; operationally too heavy for one maintainer.

### Casbin

* Good, because it is pure Python, so it installs on 3.15.
* Bad, because default deny depends on the effect chosen in the model: the wrong effect allows unmatched requests.
* Bad, because attribute rules run through `eval()` in `simpleeval`, which had a sandbox escape (CVE-2026-32640, High
  8.7, fixed in 1.0.5).
* Bad, because it has no validator and confusing packaging during its move to the ASF (`casbin`, `pycasbin`, and the
  `apache-casbin` name the README gives, which returns 404 on PyPI). There has been no release in about ten months.
* Bad, because it was the slowest in process (196 µs p50, 657 µs p99), and it blocks the event loop.
* Licence: Apache-2.0 (`pycasbin` 2.8.0).
* Security: policy rows become executable expressions.

### Excluded

* **Permify:** AGPL-3.0, denied by the licence policy.
* **Oso open-source library:** archived on 2026-10-22; its successor, Oso Cloud, is hosted only.
* **Warrant** (dormant), **Topaz** ("work in progress") and **Ory Keto** (relationship-based, with security releases
  under an enterprise licence): not scored, for the same reasons as OpenFGA and SpiceDB plus their status.

## More Information

**Local benchmarks (2026-12-06).**
* **Machine:** Apple M3, 8 GB, macOS; Python 3.15.2.
* **Engines:**
  * OPA 1.23.0, OpenFGA 1.23.0 and the `fga` CLI 0.9.0, each built from its official Go module;
  * `cedarpy` 4.12.2 and `pycasbin` 2.8.0 from PyPI.
* **Policy:** the same REX-shaped policy in each engine:
  * three nested roles per project;
  * six operations;
  * two attribute conditions;
  * a deny on writes to an archived project.
* **Method:**
  * 24 allow/deny cases: cross-project access, an unknown operation, an unknown user, the archived-project deny, and
    missing evidence or authorization;
  * 1,000 warm-up decisions, then 10,000 timed decisions;
  * medians of three runs;
  * servers called over one keep-alive HTTP connection on loopback.
* **Limits:**
  * a laptop, not PC 1;
  * no concurrency;
  * OpenFGA on its memory store (Postgres would be slower);
  * the PostgreSQL role lookup is not included.
* **Not committed:** the harness was throwaway, and the cases become the conformance suite in #46 (condition 6).

| Engine | Correct | p50 µs | p99 µs | Load ms | Server ready ms | Server RSS MB |
|---|---|---|---|---|---|---|
| Plain Python | 24/24 | 0.2 | 0.2 | 0 | - | - |
| Cedar (`cedarpy` 4.12.2, in process) | 24/24 | 32.2 | 42.2 | 12.6 | - | - |
| OPA 1.23.0 (REST, loopback) | 24/24 | 73.6 | 181.6 | 8.4 | 25 | 45.1 |
| OpenFGA 1.23.0 (REST, memory store) | 24/24 | 168.7 | 459.0 | 7.9 | 23 | 60.8 |
| Casbin (`pycasbin` 2.8.0, in process) | 24/24 | 195.8 | 656.6 | 20.6 | - | - |

**Typo test.** One policy with `evidence_signed` misspelled:

| Engine | Result |
|---|---|
| Cedar with a schema | rejected |
| OPA, `opa check` | passed silently, so the policy silently denies |
| OPA, `opa check --schema` | rejected |
| Casbin | has no validator |

**Adversarial check.** A critic tried to overturn Cedar, which had been proposed provisionally on its security
score:
* It found the ADR-0004 wheel rule, which made Cedar a hard blocker rather than a soft cost.
* It found the empty PyPI licence field.
* It found that `cedarpy` does not expose the SMT analysis.

Those findings produced the hybrid decided here.

**Sources** (official, checked 2026-12-06):
* OPA:
  * releases: <https://github.com/open-policy-agent/opa/releases>
  * performance: <https://www.openpolicyagent.org/docs/policy-performance>
  * decision logs: <https://www.openpolicyagent.org/docs/management-decision-logs>
  * advisories: <https://github.com/open-policy-agent/opa/security/advisories>
  * regorus: <https://github.com/microsoft/regorus>
* Cedar:
  * crate: <https://crates.io/crates/cedar-policy>
  * advisories: <https://github.com/cedar-policy/cedar/security/advisories>
  * paper: <https://arxiv.org/abs/2403.04651>
  * CNCF: <https://www.cncf.io/projects/cedar/>
  * `cedarpy`: <https://pypi.org/project/cedarpy/> and <https://github.com/k9securityio/cedar-py>
* OpenFGA:
  * releases: <https://github.com/openfga/openfga/releases>
  * advisories: <https://github.com/openfga/openfga/security/advisories>
  * conditions: <https://openfga.dev/docs/modeling/conditions>
* Cerbos: <https://github.com/cerbos/cerbos> and <https://docs.cerbos.dev/cerbos/latest/configuration/audit>
* SpiceDB: <https://github.com/authzed/spicedb/security/advisories> and
  <https://authzed.com/docs/spicedb/concepts/caveats>
* Casbin:
  * PyCasbin: <https://github.com/apache/casbin-pycasbin>
  * the `simpleeval` advisory: <https://github.com/advisories/GHSA-44vg-5wv2-h2hg>
* Permify: <https://github.com/Permify/permify/blob/master/LICENSE>
* Oso: <https://github.com/osohq/oso>

**Revisit** when any of these happens:
* an upgrade trigger above is met;
* a `cedarpy` release meets the precondition;
* REX needs a policy decision shared with non-Python services (the OPA fallback);
* #46's measured budget is missed.

**Follow-ups:**
* #46: authorization, conditions 1 to 8.
* #58: the audit log for condition 5; it lands before #46.
* #57 and #13: the trusted attribute sources.
* #48: the next step on the critical path, which builds on #46.
* #59: the Phase 1 gate, which needs #46's tests green.
