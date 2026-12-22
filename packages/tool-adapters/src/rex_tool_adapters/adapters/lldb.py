"""LLDB adapter (issue #75).

LLVM debugger for sandbox debugging sessions. Runs in a sandbox on PC 2
(`workers/dynamic`, #54, lab-bound) with an execution permit; tool output is
untrusted data (rule 1).

Licence review (rule 14): LLDB is licensed Apache-2.0 with the LLVM
exception, which is directly compatible with the Apache-2.0 distribution
model. It is still invoked as a separate process in the worker image.
"""

from __future__ import annotations

from rex_tool_adapters import ToolLimits, ToolResult, ToolVersion


class LldbAdapter:
    """LLDB (22.1.0) adapter implementing the ToolAdapter protocol."""

    @property
    def tool_version(self) -> ToolVersion:
        return ToolVersion(name="lldb", version="22.1.0")

    async def analyze(self, artifact_path: str, limits: ToolLimits) -> ToolResult:
        """Run LLDB on the artifact with the given limits.

        This is a stub: the real implementation runs the tool in a sandbox (#54).
        Tool output is structured as findings, not raw text (rule 1).
        """
        return ToolResult(
            tool=self.tool_version,
            findings=[],
            raw_hash="placeholder",
            exit_code=0,
        )
