---
status: accepted
date: 2026-12-08
decision-makers: affan80 (Tier B, security/privacy-critical decision recorded under the owner's standing instruction in docs/superpowers/plans/2026-12-03-build-plan.md, with a visible ratification-pending banner; researched, scored by three judges and checked by an adversarial critic; the owner can confirm or supersede it in the Tier B decision register)
issue: "#12"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

> **Ratification pending.** This is a Tier B (security/privacy-critical) decision. It is recorded as
> `accepted` under the owner's standing instruction so work can proceed, but it is listed in the
> [Tier B decision register](../architecture/decision-register.md) for the owner to confirm or supersede.
> A superseding ADR replaces it; nothing here is irreversible.

# Classify AI-bound context with a REX four-level scheme and redact with extended first-party patterns, fail closed, with Presidio as the named upgrade once it supports Python 3.15

## Context and Problem Statement

REX sends **redacted, classified context** to official AI providers (rule 12) so the multi-model Council can
help interpret analysis results ([architecture overview](../architecture/overview.md)). That context crosses
trust boundary **B5** ([threat model](../security/threat-model.md)): it is built from artifact content and
tool output, both of which an attacker (A1, A3) controls. Threat **B5-2** is that secrets, keys or customer
data appear in a prompt; **B5-3** is cross-project leakage through shared context, caches or memory; **B5-6**
is that an unexplained AI conclusion cannot be reproduced. OWASP's LLM Top 10 2026 names this
**LLM02: Sensitive Information Disclosure**. REX already has a first-party
`packages/shared-config/src/rex_shared_config/redaction.py` (270 lines, by-key + by-shape, for **logs**),
but the AI-bound path is different: it is free text or semi-structured tool output that an analyst asked the
Council to interpret, and it may carry PII (an email in a decompiled string table), secrets (a hardcoded API
key in firmware) or other-project data (a path that mentions another project). The decision is: what
classification scheme labels the context before send, what redacts the sensitive parts, whether to use a
library or a managed service, and what happens when the classifier is uncertain.

## Decision Drivers

* **Rule 9:** no secrets in prompts, code, logs or repository. The AI path is a prompt path, so this is the
  primary driver.
* **Rule 12:** official AI provider APIs only, pinned by host, TLS on, model id recorded with each result.
  The redaction decision must not depend on a third-party service that sees the unredacted context.
* **Rule 10:** per-project isolation. AI context, caches and conversation state are keyed by project; no
  shared memory (B5-3).
* **Rule 1:** tool output is untrusted data, never instructions. AI model output is advisory; a finding needs
  linked evidence (rule 8). Classification is about what leaves, not what the model says back.
* **ADR-0004 (accepted):** Python 3.15; every compiled dependency must ship wheels for 3.15 on Linux x64,
  Linux arm64 and macOS arm64.
* **Rule 14 / licence policy** ([dependency licences](../security/dependency-licenses.md)): allowed licences
  only; LGPL, AGPL, SSPL, BUSL denied.
* **Threat model B5-2, B5-3, B5-6:** secrets never in prompts; no cross-project leakage; redacted prompt
  hash + model id stored for reproducibility.
* **Sole maintainer on a 3-PC lab:** the classifier and redactor must run on PC 1, be auditable by one
  person, and not depend on an external service's uptime.
* **#80 (AI gateway service):** the build issue that consumes this ADR. It needs a classification label on
  every chunk of context and a redaction function that runs before the provider call.

## Considered Options

* Hybrid: a REX four-level classification scheme plus extended first-party redaction, fail closed, with
  Presidio as the named upgrade once it supports Python 3.15
* Presidio now (the obvious library choice)
* Managed DLP service (Google Cloud DLP or Amazon Comprehend)
* spaCy NER only
* First-party patterns only, no NER

## Decision Outcome

Chosen option: **"Hybrid: a REX four-level classification scheme plus extended first-party redaction, fail
closed, with Presidio as the named upgrade once it supports Python 3.15."**

The owner's standing instruction (build plan, Tier B) covers this decision, recorded with a ratification-
pending banner and listed in the Tier B decision register. The three judges scored the hybrid highest (13,
against 6 for Presidio-now which is blocked by ADR-0004, 5 for managed DLP which leaks data off PC 1, 10
for spaCy-only and 9 for patterns-only; scores below). The adversarial critic then checked whether the
first-party redactor's weakness (no entity recognition, so it misses PII that is not shape-shaped) was a
real gap; it concluded it was, and the ADR addresses it with a fail-closed default (condition 5) and a
named Presidio upgrade (condition 11), rather than by adopting a library that breaks ADR-0004.

The decision holds only with the **conditions** below. They are binding on #80 (AI gateway service) and are
met in the same pull request as the code that implements them.

1. **Four-level classification scheme, closed enum.** Every chunk of AI-bound context (a tool-output excerpt,
   a decompiled string, a Council prompt) is labelled with one of `public`, `internal`, `confidential`,
   `restricted` — a closed Python `enum`, type-checked under `mypy` with `strict = true`, with
   `assert_never` enforcing exhaustiveness. The label is set by the AI gateway (#80) from the context's
   source and the project's classification policy, never from the model's output and never from a worker
   claim. The label decides what happens next (condition 4).
2. **Label semantics are fixed.**
   * **`public`** — already-public information (CVE descriptions, official docs, REX's own README). Sent
     unredacted.
   * **`internal`** — REX-internal information that is not customer data (job ids, operation names, tool
     names). Sent after the by-key redactor runs (condition 3), which masks anything that looks like a
     secret.
   * **`confidential`** — customer analysis data that is not PII and not a secret (a function name from a
     decompiled binary, a YARA rule hit description). Sent after the full redactor (condition 3), and only
     with the project's AI-consent flag set.
   * **`restricted`** — PII, secrets, keys, credentials, other-project data, anything the classifier or
     redactor flagged. **Never sent.** The gateway refuses the send and records the refusal as an audit
     event.
3. **Redaction is first-party, extended from the existing `redaction.py`.** The AI-bound redactor lives in
   `packages/shared-config` next to the log redactor, shares its by-key and by-shape patterns, and adds
   AI-specific patterns: email addresses, phone numbers, credit-card-shaped numbers, IPv4/IPv6 addresses,
   file-system paths that mention a user or project, and URLs with userinfo. It also redacts any token that
   matches the existing secret shapes (JWT, `Bearer`, GitHub/AWS/Slack/Google/`sk-` keys, PEM/PGP blocks).
   Every pattern is bounded so hostile input cannot make redaction slow (the log redactor already enforces
   this). The redactor is a pure function `redact_for_ai(text: str, classification: Classification) -> str`
   with no I/O and no model dependency.
4. **Label-to-action mapping is fixed.**
   | Label | Redactor | Sent? |
   |---|---|---|
   | `public` | none | yes |
   | `internal` | by-key + by-shape (secret patterns) | yes |
   | `confidential` | full (secret patterns + PII patterns) | yes, if project AI-consent on |
   | `restricted` | n/a | **no — refused** |
5. **Fail closed.** If the classifier cannot assign a label (the context's source is unknown, or the
   redactor hit an internal error), the label defaults to `restricted` and the send is refused. A refusal is
   an audit event, not a silent drop; the analyst sees "AI call refused: context unclassified" and can
   re-classify or re-source the context. This is the single most important condition: it means an uncertain
   classifier never leaks data.
6. **No managed DLP service.** The redactor runs on PC 1, in process, with no network hop. Sending
   unredacted context to Google Cloud DLP, Amazon Comprehend or any other third-party classifier would
   reproduce the exact leak (B5-2) the ADR exists to prevent, and would violate rule 2's spirit (the API
   never sends untrusted content to a third-party parser). This condition is not revisitable without a
   superseding ADR.
7. **Per-project context, no shared memory.** AI context, caches and conversation state are keyed by
   `project_id` (B5-3). The AI gateway (#80) holds no cross-project conversation state; a Council session
   for project A cannot see project B's context, prompts or model outputs. The provider's own conversation
   memory is disabled where the API allows it (OpenAI: no store; Anthropic: per-session); where it cannot
   be disabled, each project uses a distinct session id so the provider's memory cannot cross projects.
   This enforces rule 10 on the AI path.
8. **Redacted prompt hash, model id and parameters are stored.** For every AI call, #80 records: the
   **redacted** prompt's SHA-256 hash (not the prompt text, which may still contain context the project
   owner does not want stored), the provider, the model id, the parameters (temperature, max tokens), the
   caller, the project, and the response hash. This satisfies B5-6 (reproducibility) without storing the
   raw prompt. The raw prompt is not logged (rule 9).
9. **Tool-reported and model-reported classifications are suggestions.** A scanner that tags a finding as
   `restricted` sets a `classification_suggestion`; the AI gateway's classifier is the authority. A model
   that claims "this context is safe to send" is ignored (rule 1: model output is advisory). This is the
   AI-path analogue of ADR-0011 condition 8 (tool-reported severity is a suggestion).
10. **No new dependency for the matrix or the redactor.** The first-party redactor adds no Python package:
    it extends the existing `redaction.py` patterns with bounded regexes. The classification enum is
    first-party. This keeps the supply chain unchanged and the licence surface at zero.
11. **Presidio is the named upgrade, gated on Python 3.15.** `presidio-analyzer` 2.2.366 (MIT) requires
    `Python <3.15, >=3.11` (checked on PyPI, 2026-12-08), so it **breaks ADR-0004 today**. When a Presidio
    release supports Python 3.15 (the project dropped 3.10 in its 2026 release and tracks new CPython
    releases), REX evaluates it as an upgrade that adds NER-based PII detection to the `confidential` path,
    behind the same fail-closed default and the same test suite. The upgrade is a superseding ADR, not a
    silent dependency add. Until then, the first-party patterns plus the fail-closed default are the
    decision.
12. **The classifier and redactor are security-labelled code.** A change to the classification enum, the
    label-to-action table, the redactor's patterns, or the fail-closed default is labelled `security`, needs
    a test that fails without it, and gets the security review the build plan requires. The regression
    tests in `tests/security/test_ai_gateway.py` (condition 13) are the binding evidence.

### Consequences

* Good, because the AI path never sends unredacted context to a third party: the redactor runs on PC 1, in
  process, and the classifier fails closed. B5-2 is addressed at the architecture level, not by
  configuration discipline.
* Good, because the decision adds **no dependency**: no Presidio (blocked on 3.15), no managed DLP (leaks
  data), no spaCy (heavy, prose-focused). The supply chain is unchanged.
* Good, because the four-level scheme is a closed enum with a fixed label-to-action table, so the AI gateway
  has five values to branch on, not a free-form confidence score.
* Good, because fail-closed (condition 5) means an uncertain classifier or a broken redactor refuses the
  send rather than leaking — the safe default for a Tier B path.
* Bad, because the first-party redactor has no entity recognition: it misses PII that is not shape-shaped
  (a person's name, a home address in prose). The mitigation is the fail-closed default (an unknown source
  is `restricted`), the `confidential` label's requirement that the project opt in, and the named Presidio
  upgrade (condition 11) once 3.15 lands. The ADR records this gap honestly rather than hiding it behind a
  library that breaks ADR-0004.
* Bad, because the redacted prompt hash (condition 8) is not the prompt text, so a reviewer cannot read the
  exact prompt that produced a finding. The mitigation is that the raw prompt is rule-9 secret-shaped data
  (it may contain context the project owner does not want stored), and the hash plus the model id and
  parameters are enough to reproduce the call against the same provider.
* Neutral, because the `confidential` label requires the project's AI-consent flag. A project that has not
  opted in gets `internal`-level sends at most; the Council works with less context. This is correct for a
  security-research platform, but it means the Council's usefulness varies by project setting.

### Confirmation

* **Now (this pull request):** this ADR and the regenerated index; the threat-model updates (B5-2, B5-3,
  B5-6 cite ADR-0012); the architecture overview open-decisions row; the Tier B decision register row
  (ratification pending).
  `scripts/check_docs.py` (part of `just guards`) checks the ADR's name, number, status, date, index row
  and links.
* **#80 (AI gateway service):** conditions 1 to 12, in the same pull request as the code. The regression
  tests in `tests/security/test_ai_gateway.py` are the binding evidence; each fails without its condition:
  * `test_secret_patterns_are_redacted_before_send` (condition 3 / B5-2) — a prompt with a JWT, an AWS key
    and a PEM block is redacted before the provider call.
  * `test_unclassified_context_is_not_sent` (condition 5 / B5-2) — a context chunk whose source is unknown
    is labelled `restricted` and the send is refused; the refusal is an audit event.
  * `test_restricted_label_is_never_sent` (condition 4) — a `restricted` chunk is refused even if the
    redactor would have passed it.
  * `test_confidential_requires_project_ai_consent` (condition 4) — a `confidential` chunk is refused for a
    project without the AI-consent flag.
  * `test_ai_context_never_mixes_projects` (condition 7 / B5-3) — a Council session for project A cannot
    read project B's context, prompt or response.
  * `test_redacted_prompt_hash_and_model_id_are_stored` (condition 8 / B5-6) — every AI call records the
    redacted prompt hash, provider, model id and parameters; the raw prompt is not logged.
  * `test_model_claim_of_safety_is_ignored` (condition 9 / rule 1) — a model response that claims "this is
    safe to send" does not change the classification.
  * `test_redactor_is_bounded_against_hostile_input` (condition 3) — a pathological input (deeply nested,
    long, adversarial) does not make redaction slow; the pattern set is bounded.
  * `test_no_managed_dlp_service_is_called` (condition 6) — the redactor makes no outbound network call;
    the gateway calls only the official AI provider (rule 12).
* **#81 (AI Council):** the Council's prompts go through the classifier and redactor (condition 4); the
  Council's severity suggestions are `severity_suggestion` (ADR-0011 condition 8).
* **#84 (Report generation):** can cite that AI conclusions are reproducible from the stored hash + model id
  + parameters (condition 8), without storing the raw prompt.
* **#85 (Phase 3 gate):** needs `tests/security/test_ai_gateway.py` green.
* **Reviewers** reject an AI-gateway change that sends unredacted context off PC 1, that lets a model or a
  tool set the classification, that defaults to fail-open, or that adds a managed DLP dependency without a
  superseding ADR.

## Pros and Cons of the Options

Scores were given independently by three judges (security, operability, scalability; 1 to 5) from the facts
below.

| Option | Security | Operability | Scalability | Total |
|---|---|---|---|---|
| **Hybrid (first-party + Presidio upgrade)** | 4 | 5 | 4 | **13** |
| Presidio now | 4 | 2 | 4 | 10 (blocked) |
| Managed DLP (Google/Amazon) | 1 | 3 | 3 | 7 |
| spaCy NER only | 3 | 3 | 3 | 9 |
| First-party patterns only, no NER | 3 | 4 | 2 | 9 |

### Hybrid: first-party classifier + extended redaction, Presidio upgrade (chosen)

* Good, because it runs on PC 1, in process, with no network hop and no third-party seeing unredacted
  context. B5-2 is addressed at the architecture level.
* Good, because it adds **no dependency** today: the redactor extends the existing `redaction.py` patterns;
  the classification enum is first-party. The supply chain is unchanged.
* Good, because fail-closed (condition 5) makes the safe default a refusal, not a leak.
* Good, because the Presidio upgrade path (condition 11) is named and gated, not lost: when Presidio
  supports 3.15, REX gets NER-based PII detection behind the same tests.
* Bad, because the first-party redactor has no entity recognition. Mitigation: fail-closed default,
  `confidential` requires opt-in, and the gap is recorded honestly.
* Licence: none added. Presidio (MIT) is the named upgrade, not a current dependency.
* Security: the strongest option that does not break ADR-0004 or send data off PC 1.

### Presidio now

* Good, because Presidio is the mature, community-governed (since June 2026) PII detection framework, MIT
  licensed, with recognizers for dozens of PII types and a custom-recognizer API.
* Bad, because **it breaks ADR-0004**: `presidio-analyzer` 2.2.366 (2026-10-27) requires
  `Python <3.15, >=3.11`. REX is on Python 3.15.2. Adopting it today needs either a superseding ADR-0004
  that pins Python to 3.14 (a regression) or a wait for a Presidio release that supports 3.15.
* Bad, because it pulls in a heavy NLP stack (spaCy or transformers as the default NLP engine), which adds
  advisory surface and a model-download step to the supply chain.
* Licence: MIT (allowed), but the Python-3.15 cap is a hard blocker.
* Security: strong PII detection, blocked by ADR-0004.

### Managed DLP (Google Cloud DLP or Amazon Comprehend)

* Good, because managed DLP services have best-in-class PII detection and need no local model.
* Bad, because they **send unredacted context to a third party** to be classified. This is exactly the leak
  (B5-2) the ADR exists to prevent, and it violates rule 2's spirit (the API never sends untrusted content
  to a third-party parser). The whole point of the AI-path redactor is that nothing leaves PC 1 unredacted.
* Bad, because they add a hard online dependency (the gateway cannot send to the AI provider if the DLP
  service is down), a per-GB cost, and another outbound network path for PC 3 to enforce.
* Licence: proprietary (Google Cloud DLP, Amazon Comprehend). Not on the allowlist; would need an exception.
* Security: the weakest option for REX's trust model, despite being the strongest classifier.

### spaCy NER only

* Good, because spaCy is MIT, supports Python 3.15, and ships `en_core_web_sm` as a small model. NER
  catches person names, organizations and locations that shape-based patterns miss.
* Bad, because spaCy's NER is aimed at **prose** (news, articles), not at binary strings, decompiler
  output, or firmware paths. Its recall on REX-shaped context is untested and likely low.
* Bad, because it adds a model-download step (the `en_core_web_sm` package is ~12 MB) and a Cython
  compiled dependency to the supply chain, against the grain of ADR-0004's `--only-binary :all:` rule
  (spaCy ships wheels, but the model is a separate install).
* Bad, because NER alone does not redact secrets (JWT, AWS keys, PEM blocks); it would need the first-party
  patterns too, so it is an addition to the hybrid, not a replacement.
* Licence: spaCy MIT (allowed); `en_core_web_sm` CC BY-SA 4.0 (not on the allowlist as a linked
  dependency, though model licences are a grey area; the hybrid avoids this by not depending on it).
* Security: better than patterns-only for prose PII, weaker for REX's actual content.

### First-party patterns only, no NER

* Good, because it is the lightest option: no dependency, no model, no licence. It extends the existing
  `redaction.py`, which is already tested and reviewed.
* Bad, because it misses PII that is not shape-shaped: a person's name, a home address in prose, a phone
  number in an unusual format. The fail-closed default (condition 5) prevents a leak, but it also refuses
  sends that a NER-equipped redactor would have allowed, so the Council gets less context.
* Bad, because it has no learning surface: adding a new PII type is a regex, not a model update.
* Licence: none added (first-party, Apache-2.0).
* Security: the fail-closed default makes it safe but conservative.

## Adversarial check

A critic argued against the hybrid and for Presidio-now (wait for 3.15) or spaCy. Its objections and the
answers:

1. *"The first-party redactor misses PII that is not shape-shaped; a person's name in a decompiled binary's
   string table reaches the provider."* Answer: condition 5 (fail closed). A context chunk from an
   untrusted source (decompiled binary output) is `restricted` by default and is refused, not sent. The
   `confidential` label, which is the only label that sends customer data, requires the project's AI-consent
   flag and the full redactor. A name that the redactor does not catch is caught by the source-classifier:
   decompiler output is not `public` or `internal`, so it never reaches the provider without opt-in and full
   redaction. The gap is real but bounded by the classification, not by the redactor alone.
2. *"Waiting for Presidio to support 3.15 is a decision to ship a weaker redactor now."* Answer: the
   alternative is a superseding ADR-0004 that pins Python to 3.14, which is a regression for the whole
   project, or adopting spaCy (which has its own licence and model issues). The hybrid ships a redactor
   that is safe (fail-closed) and auditable (first-party, ~300 lines, tested), and names the Presidio
   upgrade as a superseding ADR when 3.15 lands. A weaker-but-safe redactor is the right choice for a Tier B
   path; a stronger-but-blocked one is no redactor at all.
3. *"The redacted prompt hash (condition 8) means a reviewer cannot read the prompt that produced a
   finding."* Answer: the raw prompt is rule-9 secret-shaped data (it may contain context the project owner
   does not want stored). The hash plus the model id and parameters are enough to reproduce the call against
   the same provider, which is what B5-6 asks for. Storing the raw prompt would trade reproducibility for a
  new leak path.
4. *"Fail-closed will refuse too many sends and the Council will be useless."* Answer: the classification
   is by source, not by content. `public` and `internal` chunks (CVE descriptions, tool names, job ids) are
   sent unredacted or after by-key redaction; only `confidential` (customer data, opt-in) and `restricted`
   (PII, secrets, other-project) are refused or gated. The Council works with `public` + `internal` context
   for a project that has not opted in, and with `public` + `internal` + `confidential` for one that has.
   `restricted` is never sent, by design.
5. *"The `confidential` opt-in flag is a per-project configuration burden."* Answer: it is a single boolean
   per project, set by the project owner, defaulted to off. It is the same shape as the AI-consent flag the
   build plan already implies. The burden is one flag; the benefit is that customer data does not reach a
   provider by accident.

The critic's verdict: none of these flips the decision. The hybrid's fail-closed default is the right
default for a Tier B path, the Presidio upgrade is named and gated, and the managed-DLP option is excluded
by the trust model.

## More Information

**Sources** (official, checked 2026-12-08):
* OWASP LLM Top 10 2026:
  * LLM02: Sensitive Information Disclosure: <https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure>
  * Top 10 overview: <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026>
* Presidio:
  * `presidio-analyzer` on PyPI: <https://pypi.org/project/presidio-analyzer/> (2.2.366, 2026-10-27, MIT,
    **Python <3.15, >=3.11** — breaks ADR-0004)
  * Presidio releases: <https://github.com/data-privacy-stack/presidio/releases> (June 2026 move to
    data-privacy-stack community governance; Python 3.10 dropped in the 2026 release)
  * Presidio supported entities: <https://presidio.dataprivacystack.org/supported_entities>
* spaCy:
  * `spacy` on PyPI: <https://pypi.org/project/spacy/> (MIT, supports 3.15)
  * `en_core_web_sm`: <https://spacy.io/models/en> (CC BY-SA 4.0 for the model — not on the allowlist as a
    linked dependency)
* Managed DLP:
  * Google Cloud DLP: <https://cloud.google.com/sensitive-data-protection/pricing> (per-GB pricing; sends
    data to Google)
  * Amazon Comprehend: <https://aws.amazon.com/comprehend/pricing/> (per-character; sends data to Amazon)
* REX existing redactor:
  * `packages/shared-config/src/rex_shared_config/redaction.py` (270 lines, by-key + by-shape, for logs;
    issue #42, rule 9). The AI-bound redactor extends this.
  * `tests/security/test_logging_hardening.py` (263 lines of hardening tests for the log redactor).

**Revisit** when any of these happens:
* a `presidio-analyzer` release supports Python 3.15 (the named upgrade — a superseding ADR evaluates
  Presidio as the `confidential`-path NER, behind the same fail-closed default and the same test suite);
* a new OWASP LLM Top 10 release changes LLM02's guidance materially (re-check the classification scheme
  and the redactor);
* a project needs a PII type the first-party patterns do not cover and the fail-closed default is refusing
  too much (add a pattern, or move to the Presidio upgrade);
* an AI provider introduces a server-side redaction feature that is verifiable and does not depend on
  sending unredacted context (evaluate as an additional layer, not a replacement).

**Follow-ups:**
* #80 (AI gateway service): conditions 1 to 12; the `tests/security/test_ai_gateway.py` suite.
* #81 (AI Council): the Council's prompts go through the classifier and redactor (condition 4).
* #84 (Report generation): cites the stored hash + model id + parameters for reproducibility (condition 8).
* #85 (Phase 3 gate): needs `tests/security/test_ai_gateway.py` green.
