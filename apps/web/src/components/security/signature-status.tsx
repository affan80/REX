// SignatureStatus (issue #313): signature presence is not verification. The
// verified view exists only when the caller names the verifier that actually
// performed it; the copy table and the discriminated prop make a fabricated
// "verified" a type error.

import { type SignatureStatusInput, signatureView } from "@/lib/security-states";

export function SignatureStatus({ status }: { status: SignatureStatusInput }) {
  const view = signatureView(status);
  return (
    <div className={`sec sec--signature sec--signature-${status.state}`}>
      <span className="sec-badge sec-badge--signature">{view.label}</span>
      <p className="sec__detail">
        {view.detail}
        {view.verifier ? ` Verified by ${view.verifier}.` : ""}
      </p>
    </div>
  );
}
