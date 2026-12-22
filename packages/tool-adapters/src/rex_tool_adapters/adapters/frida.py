"""Frida adapter (issue #73).

Dynamic instrumentation. Runs in a sandbox on PC 2 (`workers/dynamic`, #54,
lab-bound) with an execution permit; tool output is untrusted data (rule 1).

Licence review (rule 14): Frida is licensed under the wxWindows Library
Licence (LGPL-2.1 with a broad linking exception). REX never links Frida
into Apache-2.0 code: it is invoked as a separate process inside the worker
image, so the licence does not propagate to the distribution.
"""

from __future__ import annotations

from rex_tool_adapters import ToolLimits, ToolResult, ToolVersion


class FridaAdapter:
    """Frida (17.27.0) adapter implementing the ToolAdapter protocol."""

    @property
    def tool_version(self) -> ToolVersion:
        return ToolVersion(name="frida", version="17.27.0")

    async def analyze(self, artifact_path: str, limits: ToolLimits) -> ToolResult:
        """Run Frida on the artifact with the given limits.

        This is a stub: the real implementation runs the tool in a sandbox (#54).
        Tool output is structured as findings, not raw text (rule 1).
        """
        return ToolResult(
            tool=self.tool_version,
            findings=[],
            raw_hash="placeholder",
            exit_code=0,
        )
