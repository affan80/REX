// Bottom status strip (issue #306). Presentational only: the note comes from
// the server layout (which owns the session state — see #307). It renders
// only real, local facts and never fabricated service/health status.

import { version } from "../../../package.json";

export function StatusBar({ note }: { note: string }) {
  return (
    <footer className="shell__status" role="contentinfo">
      <span>REX web {version}</span>
      <span className="shell__status-note">{note}</span>
    </footer>
  );
}
