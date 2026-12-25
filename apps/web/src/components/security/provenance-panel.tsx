// ProvenancePanel (issue #313): one definition-list renderer for "where this
// data came from". Values are text nodes; `mono` marks contract identifiers
// (hashes, ids) and `copyable` adds the clipboard affordance. The panel never
// interprets a field beyond what its label says.

import { CopyIdentifier } from "@/components/security/copy-identifier";

export type ProvenanceEntry = {
  label: string;
  value: string;
  /** Render in the monospace face (hashes, ids, jti). */
  mono?: boolean;
  /** Offer a copy control for this value (see CopyIdentifier). */
  copyable?: boolean;
};

export function ProvenancePanel({ title, entries }: { title: string; entries: ProvenanceEntry[] }) {
  return (
    <section className="sec sec--provenance">
      <h3 className="sec__title">{title}</h3>
      <dl className="sec__list">
        {entries.map((entry) => (
          <div className="sec__row" key={entry.label}>
            <dt className="sec__label">{entry.label}</dt>
            <dd className="sec__value">
              {entry.copyable ? (
                <CopyIdentifier label={entry.label} value={entry.value} mono={entry.mono} inline />
              ) : (
                <span className={entry.mono ? "sec__mono" : undefined}>{entry.value}</span>
              )}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
