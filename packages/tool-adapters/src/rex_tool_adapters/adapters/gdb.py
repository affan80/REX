"""GDB adapter (issue #74).

GNU debugger for sandbox debugging sessions. Runs in a sandbox on PC 2
(`workers/dynamic`, #54, lab-bound) with an execution permit; tool output is
untrusted data (rule 1).

Licence review (rule 14): GDB is licensed GPL-3.0. REX never links GDB into
Apache-2.0 code: it is invoked as a separate process inside the worker image
(execution as a subprocess is aggregation, not derivation), so GPL-3.0 does
not propagate to the distribution.
"""

from __future__ import annotations

from rex_tool_adapters import ToolLimits, ToolResult, ToolVersion


class GdbAdapter:
    """GDB (18.1) adapter implementing the ToolAdapter protocol."""

    @property
    def tool_version(self) -> ToolVersion:
        return ToolVersion(name="gdb", version="18.1")

    async def analyze(self, artifact_path: str, limits: ToolLimits) -> ToolResult:
        """Run GDB on the artifact with the given limits.

        This is a stub: the real implementation runs the tool in a sandbox (#54).
        Tool output is structured as findings, not raw text (rule 1).
        """
        return ToolResult(
            tool=self.tool_version,
            findings=[],
            raw_hash="placeholder",
            exit_code=0,
        )
