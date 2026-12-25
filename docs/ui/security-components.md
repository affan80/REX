# Shared security components (issue #313)

Status: implemented on `dev` (Wave 3 of #323). Every component is a thin renderer over the fixed
copy in [`apps/web/src/lib/security-states.ts`](../../apps/web/src/lib/security-states.ts); the unit
tests in [`apps/web/test/security-states.test.ts`](../../apps/web/test/security-states.test.ts) and
[`security-components.test.ts`](../../apps/web/test/security-components.test.ts) pin the behaviour
rules. Import from the barrel: `@/components/security`.

## Behaviour rules the components encode

1. **"Untrusted" is not a malware verdict** — it says content has not been vetted, nothing more.
2. **"Signature present" is not "signature verified"** — the verified view exists only when the
   caller names the verifier that actually performed it.
3. **AI-generated text is advisory** — never evidence, never proof of a finding.
4. **A researcher review state renders only when persisted data backs it** (reviewer + time);
   anything less renders nothing.
5. **Authorization copy never reveals whether an inaccessible resource exists.**
6. **All untrusted strings render as text** — no component accepts or produces HTML
   (`dangerouslySetInnerHTML` is structurally forbidden by test).

## Components and correct usage

### `UntrustedArtifactNotice`

Before any artifact-derived content or download.

```tsx
import { UntrustedArtifactNotice } from "@/components/security";

<UntrustedArtifactNotice subject={artifact.filename} />
```

Use before rendering or offering any artifact. Do not use it as a label for a *decision* about the
content — it makes no claim beyond "not vetted".

### `AiGeneratedLabel`

Next to any AI-derived text block.

```tsx
<AiGeneratedLabel />
```

The AI Council screens (#321) place it on every model answer. It never appears on evidence records.

### `SignatureStatus`

For evidence/artifact signatures. The prop is a discriminated union, so "verified" without a named
verifier does not compile:

```tsx
<SignatureStatus status={{ state: "present" }} />
<SignatureStatus status={{ state: "verified", verifiedBy: "evidence verifier (issue #312)" }} />
```

Only a caller that actually verified against a trusted public key (matrix §7 rule 2) may pass
`state: "verified"`. At runtime, an empty verifier downgrades the view to "present".

### `EvidenceIntegrityMetadata`

The integrity fields of one signed evidence record, exactly as the API returns them (OpenAPI
`EvidenceOut` fields; #311/#312 pass SDK objects straight in):

```tsx
<EvidenceIntegrityMetadata
  evidence={{
    evidenceId, permitJti, artifactSha256, resultHash, toolName, signerKid, signedAt,
  }}
/>
```

`signedAt` is epoch seconds per the contract; 0/missing renders no timestamp (never invented).

### `ProvenancePanel`

Generic "where this data came from" list. Labels state what a value is; values are text nodes.

```tsx
<ProvenancePanel
  title="Artifact provenance"
  entries={[
    { label: "SHA-256", value: artifact.sha256, mono: true, copyable: true },
    { label: "Uploaded by", value: session.subject },
  ]}
/>
```

### `CopyIdentifier`

Clipboard affordance for contract identifiers. Announces the outcome via a polite live region; a
blocked clipboard shows an honest failure, never a fake success.

```tsx
<CopyIdentifier label="Evidence ID" value={evidence.evidenceId} />
```

### `AuthorizationError` and `PermissionDeniedState`

Both render the one canonical sentence that neither confirms nor denies the resource's existence.
`AuthorizationError` is the inline `role="alert"` variant; `PermissionDeniedState` is the full-page
state composed from the shared #315 `StateMessage` (`kind: "forbidden"`).

```tsx
<AuthorizationError />
<PermissionDeniedState guidance="Ask the project owner to add you to the project." />
```

Use these for 403 responses. Do not branch copy on the resource "existing" — the API's deny-by-
default semantics do not permit it.

### `RedactionNotice`

Where the API or policy withheld content. Show the API-provided reason only when the contract
returns one, as text:

```tsx
<RedactionNotice />
<RedactionNotice reason={record.redaction_reason} />
```

### `ResearcherReviewState`

Presentation of a persisted review state; renders `null` unless the API actually persisted a state
with reviewer and time (rule 4). There is no invented backend state.

```tsx
<ResearcherReviewState review={{ status: "unreviewed" }} />            {/* renders nothing */}
<ResearcherReviewState review={{ status: "approved", reviewer: record.reviewer, reviewedAt: record.reviewed_at }} />
```

## Styling and accessibility

- All styles come from the #305 semantic tokens (`globals.css`, section "Shared security
  components"); the structural test forbids raw colors in that section.
- Status meaning is carried by text labels beside colour cues; nothing is colour-only.
- Focus states follow the global focus ring; `CopyIdentifier` exposes an accessible name
  (`Copy {label}`) and a live region; notices are `role="note"`, authorization failures
  `role="alert"`.
