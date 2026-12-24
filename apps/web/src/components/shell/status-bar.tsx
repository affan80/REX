// Bottom status strip (issue #306). Only real, local facts: the web app
// version and the honest session state. No fabricated service/health status —
// the UI probes nothing yet, so it claims nothing.

import { version } from "../../../package.json";

export function StatusBar() {
  return (
    <footer className="shell__status" role="contentinfo">
      <span>
        REX web {version}
      </span>
      <span className="shell__status-note">No authenticated session — sign-in pending</span>
    </footer>
  );
}
