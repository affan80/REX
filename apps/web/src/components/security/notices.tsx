// Shared security-aware components (issue #313): thin server-component
// renderers over the fixed copy in src/lib/security-states.ts. Every value a
// component displays is a text node — React escapes them; none of these
// components accept or produce HTML.

import { AI_LABEL_COPY, REDACTION_COPY, UNTRUSTED_COPY } from "@/lib/security-states";

function Badge({ tone, label }: { tone: "notice" | "ai" | "redacted"; label: string }) {
  return <span className={`sec-badge sec-badge--${tone}`}>{label}</span>;
}

/** "Untrusted" means not vetted — never a verdict about the content (rule 1). */
export function UntrustedArtifactNotice({ subject }: { subject?: string }) {
  return (
    <aside className="sec sec--notice" role="note">
      <Badge tone="notice" label={UNTRUSTED_COPY.label} />
      <p className="sec__detail">{UNTRUSTED_COPY.detail}</p>
      {subject ? <p className="sec__subject">{subject}</p> : null}
    </aside>
  );
}

/** AI output is advisory and never evidence (rule 3). */
export function AiGeneratedLabel({ detail }: { detail?: string }) {
  return (
    <span className="sec sec--inline">
      <Badge tone="ai" label={AI_LABEL_COPY.label} />
      <span className="sec__detail">{detail ?? AI_LABEL_COPY.detail}</span>
    </span>
  );
}

/** Content withheld on purpose, with the API-provided reason as text when given. */
export function RedactionNotice({ reason }: { reason?: string }) {
  return (
    <aside className="sec sec--notice" role="note">
      <Badge tone="redacted" label={REDACTION_COPY.label} />
      <p className="sec__detail">{reason ? `${REDACTION_COPY.detail} Reason: ${reason}` : REDACTION_COPY.detail}</p>
    </aside>
  );
}
