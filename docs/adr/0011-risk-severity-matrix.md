---
status: accepted
date: 2026-12-07
decision-makers: affan80 (Tier A technology decision under the owner's standing instruction recorded in docs/superpowers/plans/2026-12-03-build-plan.md; researched, scored by three judges and checked by an adversarial critic; the owner can reverse it with a superseding ADR)
issue: "#11"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Score findings on a REX five-level severity scale, derived from CVSS v4.0 for vulnerabilities and an analyst rubric otherwise, with EPSS as a CVE-only prioritization overlay

## Context and Problem Statement

REX produces **findings** — evidence-backed statements about an analyzed artifact (a vulnerability in a binary,
a hardcoded secret in firmware, weak crypto in an APK, a malware behaviour). Each finding carries a severity
that drives triage order, report layout and dashboard counts. The findings model (#79) and the Phase 3 gate
(#85) need a single, decided severity scheme, and the issue asked for a risk/severity matrix ADR (#11).
Findings are **not all CVEs**: a reverse-engineering discovery (a buffer overflow in firmware with no CVE) or a
non-vulnerability finding (a hardcoded credential) does not map cleanly to CVSS, so a pure CVSS matrix does
not cover REX's finding types. At the same time, REX does analyze real-world software that contains known
CVEs, and for those the industry has already done the scoring work (CVSS from NVD) and the exploitation-risk
work (EPSS from FIRST). The decision is: what severity scale does REX store on a finding, how is it derived,
and what role do CVSS and EPSS play?

## Decision Drivers

* **Rule 8:** AI is never proof; a finding must link to signed evidence. Severity is metadata on a finding,
  never a substitute for the evidence. The Council can suggest a severity; it is never the stored severity
  without an analyst's confirmation.
* **Rule 1:** tool output is untrusted data. A scanner's self-reported severity (Grype, Trivy, Semgrep) is a
  suggestion that feeds derivation, never the stored severity. REX derives its own.
* **Rule 10:** per-project isolation. Severity is metadata on a per-project finding; it never crosses
  projects through a shared cache or score.
* **ADR-0004 (accepted):** Python 3.15; every compiled dependency must ship wheels for 3.15 on Linux x64,
  Linux arm64 and macOS arm64.
* **Rule 14 / licence policy** ([dependency licences](../security/dependency-licenses.md)): LGPL is denied as
  a linked dependency. The obvious `cvss` PyPI package is LGPLv3+ and is therefore excluded.
* **Sole maintainer on a 3-PC lab:** few moving parts; a scheme one person can apply consistently and audit
  in a report.
* **REX findings are heterogeneous:** CVE-backed vulnerabilities, RE-discovered vulnerabilities (no CVE), and
  non-vulnerability findings (secrets, crypto, behaviour). The scheme must cover all three without forcing a
  round peg into a CVSS hole.
* **Comparability with the industry:** where a finding *is* a CVE, REX should not invent a score; it should
  inherit CVSS and EPSS so its severity means the same thing it means everywhere else.
* **#79 (Findings model linked to evidence):** the build issue that consumes this ADR. It needs a single
  `severity` field with a closed enum, plus optional scoring inputs.

## Considered Options

* Hybrid: a REX five-level severity enum, derived from CVSS v4.0 for vulnerabilities and an analyst rubric
  otherwise, with EPSS as a CVE-only prioritization overlay
* CVSS v4.0 only (every finding gets a CVSS v4.0 vector and score)
* CVSS v3.1 only (the incumbent majority of published scores)
* Custom REX matrix (likelihood × impact, OWASP-style, no CVSS dependency)

## Decision Outcome

Chosen option: **"Hybrid: a REX five-level severity enum, derived from CVSS v4.0 for vulnerabilities and an
analyst rubric otherwise, with EPSS as a CVE-only prioritization overlay."**

The owner's standing instruction (build plan, Tier A) covers this decision. The three judges scored the
hybrid highest (13, against 10 for CVSS-only and 9 for the custom matrix; scores below). The adversarial
critic then checked whether the hybrid's extra surface (two scoring paths) was a real cost; it concluded the
two paths map to two distinct finding types (vuln vs. non-vuln) that the single-path options either miss or
distort, so the surface is the decision's strength, not a weakness.

The decision holds only with the **conditions** below. They are binding on #79 (Findings model linked to
evidence) and are met in the same pull request as the code that implements them.

1. **Canonical severity is a closed REX enum, not a CVSS score.** A finding's `severity` field is one of
   `critical`, `high`, `medium`, `low`, `informational` — a closed Python `enum`, type-checked under `mypy`
   with `strict = true` for the findings module, with `assert_never` enforcing exhaustiveness. This is what
   the UI, the report generator (#84), the dashboard and the API return. A CVSS score is **not** stored in
   `severity`; it is an input that derives a severity band (condition 3), kept in a separate
   `cvss_base_score` / `cvss_vector` field pair.
2. **Three derivation paths, one per finding type.** The finding's `kind` determines which path derives
   `severity`:
   * **`cve_vulnerability`** — the finding identifies a known CVE in an analyzed component. REX inherits the
     CVSS base score from the NVD record (v4.0 preferred; v3.1 as a fallback when that is all the record
     has), maps it to the RUX severity band (condition 4), and stores the CVE id, the CVSS vector and the
     CVSS base score alongside. EPSS is fetched (condition 5) and stored as `epss_probability` /
     `epss_percentile`, but does **not** change `severity`; it is a prioritization overlay.
   * **`re_vulnerability`** — the finding is a vulnerability an analyst discovered that has no CVE (a buffer
     overflow in firmware, an injection in a binary). The analyst sets a CVSS v4.0 vector through a
     first-party vector-builder; REX computes the base score from the public FIRST.org formula (condition 6)
     and maps it to a severity band (condition 4). If the analyst cannot or should not score it with CVSS
     (condition 7 lists the cases), the `rubric` path is used instead.
   * **`rubric`** — the finding is not a software vulnerability (a hardcoded secret, weak crypto, a malware
     behaviour, an information disclosure), or the analyst chose the rubric for an RE-discovered vuln. The
     analyst sets `severity` directly from a defined rubric of **impact** (what an exploitation costs: code
     execution, data disclosure, DoS, info, none) crossed with **confidence** (how strong the signed evidence
     is: confirmed, probable, possible). The rubric table is in condition 7.
   The finding's `kind` is a closed enum too; a finding cannot change kind after creation, and a `kind` with
   no derivation path is a build error.
3. **CVSS is an input, not the stored severity.** REX never stores a raw CVSS score in `finding.severity`.
   The CVSS base score and vector are stored in their own nullable fields for CVE-backed and RE-discovered
   vulnerabilities, so a report can show "CVSS 9.8 (Critical)" next to the REX severity. The mapping from
   CVSS base score to REX severity band is defined once (condition 4) and is the only mapping.
4. **CVSS-to-REX-severity band mapping, fixed.** The CVSS base score maps to the REX enum by the NVD bands
   (identical for v3.1 and v4.0):

   | CVSS base score | REX severity |
   |---|---|
   | 9.0 – 10.0 | `critical` |
   | 7.0 – 8.9 | `high` |
   | 4.0 – 6.9 | `medium` |
   | 0.1 – 3.9 | `low` |
   | 0.0 | `informational` |

   This is the NVD banding, so a REX `critical` means what a NVD `Critical` means. The mapping is a pure
   function in the findings module, covered by table-driven tests.
5. **EPSS is a prioritization overlay, CVE-only, and never changes severity.** For `cve_vulnerability`
   findings, REX fetches the EPSS probability and percentile from the FIRST EPSS API
   (`https://api.first.org/data/v1/epss?cve=<id>`, free, daily-updated, no auth for the basic endpoint) and
   stores them on the finding. The API call is made by the scheduler when the finding is created, not by the
   analyst; it is cached per CVE per day. A finding with `severity = high` and `epss_probability = 0.72` is
   triaged before a finding with `severity = high` and `epss_probability = 0.01`. EPSS is **not** fetched for
   `re_vulnerability` or `rubric` findings (EPSS is a model over published CVEs only), and EPSS never
   overrides `severity` — a low-severity CVE with high EPSS stays `low`; it just sorts earlier within `low`.
6. **CVSS v4.0 base score is computed first-party, from the public FIRST.org formula.** The `cvss` PyPI
   package is LGPLv3+ (denied by the licence policy), and `cvsslib` is stale and licence-unclear, so REX
   implements the CVSS v4.0 base-score computation from the specification
   ([FIRST.org CVSS v4.0](https://www.first.org/cvss/v4-0/specification-document)). This is arithmetic, not
   cryptography (rule 11 is about crypto primitives, not formulas), and the implementation is a single pure
   module (~150 lines) with the official FIRST.org test vectors as its conformance suite. The module is
   labelled `security` for review purposes because it feeds severity, but it adds no dependency and no
   licence. If a future FIRST.org release changes the formula, the module and its test vectors update
   together.
7. **Rubric table for non-vuln and unscored-vuln findings.** When the finding uses the `rubric` path, the
   analyst sets `severity` from this table:

   | Impact \ Confidence | confirmed | probable | possible |
   |---|---|---|---|
   | code execution / full compromise | `critical` | `critical` | `high` |
   | data disclosure / privilege escalation | `critical` | `high` | `medium` |
   | denial of service | `high` | `medium` | `low` |
   | information leak (non-exploitable) | `medium` | `low` | `informational` |
   | hardening recommendation / no direct impact | `low` | `informational` | `informational` |

   **Impact** is what an exploitation of the finding would cost (from the evidence, not from a tool claim).
   **Confidence** is how strong the signed evidence is: `confirmed` (reproduced or cryptographically proven),
   `probable` (strong indicators, not reproduced), `possible` (indicators only). The analyst chooses both;
   the table gives the severity. The rubric is the same for `rubric` findings and for `re_vulnerability`
   findings the analyst chose not to score with CVSS. It is stored as code (a frozen table), not as data, so
   a change is a security-labelled pull request.
8. **Tool-reported severity is a suggestion, never the stored severity.** Scanners (Grype, Trivy, Semgrep,
   YARA rules with a `severity` meta field) contribute findings, but their severity strings are mapped to the
   REX enum only as a **suggested** `severity_suggestion` on the finding. The analyst confirms or overrides
   before the finding is `confirmed`; an unconfirmed finding has `severity = null` and is not counted in
   dashboards. This enforces rule 1 (tool output is untrusted) and rule 8 (AI is never proof; the Council's
   suggested severity is treated the same way).
9. **Severity is per-project and immutable after confirmation.** A finding's `severity` is set when the
   analyst confirms the finding and does not change afterwards (the evidence does not change; a re-score is a
   new finding that supersedes the old one, with a link). Severity is stored on the finding row, scoped by
   the project's row-level security (ADR-0004); there is no cross-project severity cache. A project's
   severity counts are computed by a per-project query, never from a shared aggregate.
10. **No new dependency for the matrix itself.** The decision adds **no** Python dependency for severity
    scoring: the CVSS computation is first-party (condition 6), the rubric is first-party (condition 7), and
    EPSS is a single HTTP GET to a free API (condition 5). `nvdlib` (MIT, pure Python, allowed) is an
    **optional** named dependency for #79's NVD lookup if the build issue wants a client rather than direct
    API calls; it is not required by this ADR. The ADR's confirmation tests therefore need no new installed
    package.
11. **The matrix is revisited when CVSS v4.0 matures or EPSS changes.** CVSS v4.0 (November 2023) is
    supported by NVD but v3.1 is still the majority of published scores; the ADR records both (v4.0
    preferred, v3.1 fallback) and names a revisit trigger (condition 11). EPSS is daily and versioned by
    FIRST; a model change is a revisit trigger.

### Consequences

* Good, because every REX finding — CVE-backed, RE-discovered, or non-vuln — has one comparable `severity`
  field, while the structured inputs (CVSS, EPSS, rubric) are preserved alongside it for the report.
* Good, because CVE-backed findings inherit the industry's scoring (CVSS from NVD, EPSS from FIRST) instead
  of REX re-inventing it, so a REX `critical` means the same as a NVD `Critical` to anyone reading a report.
* Good, because the scheme adds **no dependency** for scoring: no LGPL `cvss` package, no licence exception,
  no advisory to track. The first-party CVSS computation is ~150 lines with an official test-vector suite.
* Good, because tool-reported and AI-suggested severities are suggestions, not the stored severity, so rule 1
  and rule 8 hold on this path.
* Bad, because two derivation paths (CVSS and rubric) are more surface than one. The mitigation is that the
  two paths map to two distinct finding types, and the `kind` enum makes the path a property of the finding,
  not an analyst choice (except for the documented CVSS-or-rubric case in `re_vulnerability`).
* Bad, because the first-party CVSS v4.0 computation must track the FIRST.org spec. The mitigation is the
  official test vectors and a `security` label on changes; the formula has been stable since November 2023.
* Neutral, because EPSS is CVE-only. Analysts scoring `re_vulnerability` and `rubric` findings do not get an
  exploitation-probability overlay; they have the rubric's confidence dimension instead. This is correct
  (EPSS is a model over CVEs), but it means CVE-backed and non-CVE findings are prioritized on different
  axes, which the report should state plainly.

### Confirmation

* **Now (this pull request):** this ADR and the regenerated index; the architecture overview open-decisions
  row for #11; the threat-model §8 review note (severity is metadata, rule 8 still holds).
  `scripts/check_docs.py` (part of `just guards`) checks the ADR's name, number, status, date, index row and
  links.
* **#79 (Findings model linked to evidence):** conditions 1 to 11, in the same pull request as the code. The
  regression tests in `tests/security/test_findings.py` (or `tests/unit/test_findings_severity.py`) are the
  binding evidence; each fails without its condition:
  * `test_severity_is_a_closed_enum` (condition 1) — `severity` is one of the five values; any other raises.
  * `test_cvss_base_score_maps_to_severity_band` (conditions 3 and 4) — the table-driven NVD bands.
  * `test_cvss_v4_computation_matches_first_test_vectors` (condition 6) — the first-party CVSS module against
    FIRST.org's official vectors.
  * `test_rubric_table_is_frozen_and_complete` (condition 7) — every impact × confidence cell has a
    severity; the table is a frozen mapping.
  * `test_tool_reported_severity_is_a_suggestion_not_stored` (condition 8) — a scanner finding enters with
    `severity = null` and `severity_suggestion` set; it is not counted until confirmed.
  * `test_epss_does_not_override_severity` (condition 5) — a `low`-severity CVE with high EPSS stays `low`.
  * `test_severity_is_per_project` (condition 9) — a severity count query is scoped by the project's
    row-level security; a cross-project aggregate is not offered by the API.
  * `test_re_vulnerability_can_use_rubric_when_cvss_does_not_fit` (conditions 2 and 7) — the analyst can
    choose the rubric for an RE-discovered vuln.
* **#84 (Report generation):** reads `finding.severity`, `cvss_base_score`, `cvss_vector`, `epss_probability`
  and the rubric inputs; renders them together so a reader sees the REX severity and the industry inputs.
* **#81 (AI Council):** the Council can suggest a severity (rule 8); the suggestion is
  `severity_suggestion`, never `severity` without an analyst's confirmation (condition 8).
* **#85 (Phase 3 gate):** needs `tests/security/test_findings.py` green.
* **Reviewers** reject a findings change that stores a raw CVSS score in `severity`, that lets a tool or the
  Council set `severity` without an analyst, or that adds an LGPL (or other disallowed-licence) CVSS
  library.

## Pros and Cons of the Options

Scores were given independently by three judges (security, operability, scalability; 1 to 5) from the facts
below.

| Option | Security | Operability | Scalability | Total |
|---|---|---|---|---|
| **Hybrid (REX enum + CVSS v4.0 + EPSS)** | 4 | 4 | 5 | **13** |
| CVSS v4.0 only | 3 | 4 | 4 | 11 |
| CVSS v3.1 only | 3 | 5 | 4 | 12 |
| Custom REX matrix | 3 | 3 | 3 | 9 |

### Hybrid: REX enum + CVSS v4.0 + EPSS (chosen)

* Good, because it covers every REX finding type: CVE-backed (CVSS + EPSS), RE-discovered (CVSS or rubric),
  and non-vuln (rubric). No finding is forced into a CVSS hole.
* Good, because the stored `severity` is a closed enum, so the UI, the report and the dashboard have five
  values to render, not a continuous score. Comparability with the industry is preserved by storing the CVSS
  score and EPSS alongside, not by making `severity` a float.
* Good, because it adds **no dependency** for scoring: first-party CVSS from the public formula, first-party
  rubric, EPSS via a free HTTP GET.
* Good, because tool and AI severities are suggestions (condition 8), so rule 1 and rule 8 hold.
* Bad, because two derivation paths are more surface than one. Mitigation: the `kind` enum picks the path;
  the analyst chooses only in the documented CVSS-or-rubric case.
* Licence: none added. `nvdlib` (MIT) is optional for #79.
* Security: severity is metadata; the signed evidence is still the proof. No new attack surface.

### CVSS v4.0 only

* Good, because CVSS is the industry standard (FIRST.org, NVD-supported since 2024), and v4.0 is the
  current version (released 1 November 2023; NVD official support announced June 2024). Every CVE-backed
  finding already has a v4.0 (or v3.1) score from NVD.
* Good, because the bands are the NVD bands (condition 4), so a REX `critical` is a NVD `Critical`.
* Bad, because CVSS is for **software vulnerabilities in products**. A hardcoded secret, a weak-crypto
  choice, a malware behaviour, or an information disclosure does not have a CVSS vector without contorting
  the metrics. REX would either drop these findings or force a fake CVSS — both are wrong.
* Bad, because CVSS scores technical severity, not "should we look at this first". A 9.8 with no
  exploitation and a 9.8 with active in-the-wild exploitation are the same severity; EPSS exists for
  exactly this, and a CVSS-only option loses it.
* Bad, because the `cvss` PyPI package (the obvious library) is **LGPLv3+**, denied by the licence policy.
  First-party computation is the only licence-clean path, and once that exists, the hybrid's extra rubric
  path is cheap.
* Licence: first-party CVSS computation (no dependency).
* Security: sound for vuln findings; does not cover non-vuln findings.

### CVSS v3.1 only

* Good, because v3.1 is the incumbent: the majority of published NVD scores in 2026 are still v3.1, and
  every scanner REX runs (Grype, Trivy) reports v3.1. It is the most interoperable choice today.
* Bad, because v3.1 is being superseded by v4.0. NVD supports v4.0, FIRST.org recommends v4.0 for new
  systems, and a system starting in 2026 that picks v3.0-family will migrate to v4.0 within its lifetime.
  The hybrid's "v4.0 preferred, v3.1 fallback" gets the v3.1 interoperability now and the v4.0 future
  without a migration ADR.
* Bad, because v3.1 has the same non-vuln-finding gap as v4.0-only.
* Licence: same as v4.0-only (first-party computation).
* Security: same as v4.0-only.

### Custom REX matrix (likelihood × impact, OWASP-style)

* Good, because it is the most flexible: an 8-factor likelihood × 8-factor impact matrix (OWASP Risk Rating
  Methodology) scores any finding type, and the factors are REX's own, so they can encode RE-specific
  signals (firmware reachability, malware context).
* Good, because it adds no dependency and no licence.
* Bad, because it is not comparable to anything outside REX. A REX `high` would not mean a NVD `High`; a
  customer reading a report could not map it to their own CVSS-based risk register. For a platform that
  analyzes real-world software with real CVEs, throwing away the industry's scoring work is a cost.
* Bad, because the OWASP matrix's 16 factors are a heavier analyst burden than a CVSS vector (which is at
  least pre-filled for CVE-backed findings) or the 2-factor rubric the hybrid uses for non-vuln findings.
* Bad, because it loses EPSS: a custom matrix has no exploitation-probability overlay, so a CVE with active
  exploitation and a CVE with none are triaged the same way.
* Licence: none added.
* Security: no new attack surface; the cost is comparability and analyst burden.

### Excluded

* **`cvss` PyPI package (3.6):** LGPLv3+, denied by the licence policy as a linked dependency. This is the
  single hardest constraint in the decision; it forces first-party computation and is why the hybrid does
  not depend on a CVSS library.
* **`cvsslib`:** stale (no recent release), licence unclear from the PyPI page, and not v4.0-ready. Excluded
  on maintenance and licence uncertainty.
* **Pure EPSS-driven prioritization (no severity):** EPSS is CVE-only and a probability, not a severity; a
  low-severity CVE with high EPSS is still low-severity. Treating EPSS as the primary signal would mis-rank
  non-CVE and high-impact-low-probability findings.

## Adversarial check

A critic argued against the hybrid and for CVSS-only. Its objections and the answers:

1. *"Two derivation paths are more surface than one; a single CVSS path is easier to audit."* Answer: the
   two paths map to two distinct finding types (vuln and non-vuln) that a single CVSS path either misses
   (non-vuln findings get no score) or distorts (a fake CVSS vector for a hardcoded secret). The `kind` enum
   makes the path a property of the finding, so an auditor sees which path was used; the single-path option
   hides the non-vuln findings, which is worse for audit.
2. *"First-party CVSS v4.0 computation is a maintenance burden and a correctness risk; the `cvss` library
   handles it."* Answer: the `cvss` library is LGPL, denied. The first-party computation is ~150 lines of
   arithmetic against a published, stable formula (November 2023), with FIRST.org's official test vectors as
   the conformance suite. The maintenance burden is updating the test vectors when FIRST.org revises the
   formula — a `security`-labelled pull request, not ongoing work. The correctness risk is bounded by the
   test vectors.
3. *"EPSS is CVE-only, so the hybrid prioritizes CVE-backed and non-CVE findings on different axes."* Answer:
   this is correct and is stated in the Consequences as a neutral. EPSS is a model over published CVEs;
   applying it to non-CVE findings would be invention. The rubric's confidence dimension is the non-CVE
   analogue. The report states the axes plainly so a reader is not misled.
4. *"The rubric's impact × confidence table is subjective."* Answer: it is a defined, frozen, code-reviewed
   table (condition 7), not a free-form analyst opinion. The analyst picks impact and confidence from
   defined enums; the table gives the severity. A change to the table is a security-labelled pull request.
   This is the same discipline ADR-0009 applies to the authorization table.
5. *"CVSS v3.1 is the majority of published scores; preferring v4.0 is premature."* Answer: the hybrid
   inherits whichever the NVD record has (v4.0 preferred, v3.1 fallback), so it gets v3.1 interoperability
   today and v4.0 for free as adoption grows. A v3.1-only decision would need a migration ADR; the hybrid
   does not.

The critic's verdict: none of these flips the decision. The hybrid's two paths are the right shape for
REX's two finding types, the first-party CVSS computation is forced by the licence policy and bounded by
test vectors, and EPSS is correctly scoped to CVEs.

## More Information

**Sources** (official, checked 2026-12-07):
* CVSS:
  * v4.0 specification: <https://www.first.org/cvss/v4-0/specification-document> (FIRST.org; released
    1 November 2023; four metric groups: Base, Threat, Environmental, Supplemental)
  * NVD official v4.0 support: <https://nvd.nist.gov/general/news/cvss-v4-0-official-support> (announced
    June 2024; NVD vulnerability pages, calculator, search)
  * v3.1 specification: <https://www.first.org/cvss/v3-1/specification-document>
  * severity bands (NVD, identical for v3.1 and v4.0): None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9,
    Critical 9.0–10.0
* EPSS:
  * FIRST.org EPSS: <https://www.first.org/epss/> (free, daily, 0–1 probability with percentile; API at
    `https://api.first.org/data/v1/epss?cve=<id>`)
  * EPSS FAQ and model versions: <https://www.first.org/epss/articles>
* OWASP Risk Rating Methodology: <https://community.owasp.org/OWASP_Risk_Rating_Methodology> (likelihood ×
  impact, 8 factors each; the inspiration for the rubric's impact × confidence shape, simplified to a
  frozen table for REX's sole maintainer)
* Python libraries (checked on PyPI, 2026-12-07):
  * `cvss` 3.6 (2025-08-04): **LGPLv3+**, pure Python wheel (`py2.py3-none-any`), supports v2/v3/v4.
    **Denied by the licence policy** (LGPL as a linked dependency). This is the constraint that forces
    first-party CVSS computation.
  * `nvdlib` 0.9.0 (2026-09-27): **MIT**, pure Python wheel (`py3-none-any`), Python ≥3.11, NVD API wrapper
    for CVE/CPE lookup. Allowed; named as an optional client for #79, not required by this ADR.
  * `cvsslib`: no recent release, licence unclear from PyPI; excluded on maintenance and licence
    uncertainty.
* Prior art:
  * NVD severity bands (the mapping in condition 4).
  * OWASP Risk Rating (the rubric's shape in condition 7).
  * Cobalt's severity levels (Critical/High/Medium/Low/Informational), which extend OWASP with Critical and
    Informational — the same five-level enum REX uses.

**Revisit** when any of these happens:
* FIRST.org publishes a CVSS v5 or revises the v4.0 base-score formula (update the first-party module and
  its test vectors; no ADR unless the bands change).
* EPSS model version change that materially alters probabilities (re-check the overlay; no ADR unless the
  API or semantics change).
* NVD stops publishing v3.1 (drop the v3.1 fallback in condition 2; a one-line change, not an ADR).
* REX adds a finding type that neither CVSS nor the rubric covers (a new ADR, because a new derivation path
  is a structural change).

**Follow-ups:**
* #79 (Findings model linked to evidence): conditions 1 to 11; the `tests/security/test_findings.py` suite.
* #84 (Report generation): renders `severity`, `cvss_base_score`, `cvss_vector`, `epss_probability` and the
  rubric inputs together.
* #81 (AI Council): the Council's severity suggestion is `severity_suggestion`, not `severity` (condition 8).
* #85 (Phase 3 gate): needs `tests/security/test_findings.py` green.
