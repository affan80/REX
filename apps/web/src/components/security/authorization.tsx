// Authorization surfaces (issue #313): one canonical copy for every
// authorization outcome, so the UI can never reveal whether an inaccessible
// resource exists (rule 5). AuthorizationError is the inline/alert variant;
// PermissionDeniedState is the full state surface and composes the shared
// #315 StateMessage so the visual language stays consistent.

import { StateMessage } from "@/components/states/state-message";
import { AUTHORIZATION_COPY } from "@/lib/security-states";

/** Inline authorization failure: same sentence for exists-but-denied and not-visible. */
export function AuthorizationError({ guidance }: { guidance?: string }) {
  return (
    <div className="sec sec--authorization" role="alert">
      <span className="sec-badge sec-badge--authorization">{AUTHORIZATION_COPY.label}</span>
      <p className="sec__detail">{AUTHORIZATION_COPY.detail}</p>
      {guidance ? <p className="sec__subject">{guidance}</p> : null}
    </div>
  );
}

/** Full-page permission-denied state, rendered through the shared primitive. */
export function PermissionDeniedState({ guidance, children }: { guidance?: string; children?: React.ReactNode }) {
  return (
    <section className="page">
      <StateMessage kind="forbidden">
        <p className="state__meta">{guidance}</p>
        {children}
      </StateMessage>
    </section>
  );
}
