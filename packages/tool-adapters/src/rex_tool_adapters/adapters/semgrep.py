"""Semgrep adapter (issue #64).

Static analysis with custom rules. Runs in a sandbox on PC 2 (#54, lab-bound). Tool output is untrusted data (rule 1).
"""

from __future__ import annotations

from rex_tool_adapters import ToolLimits, ToolResult, ToolVersion


class SemgrepAdapter:
    """Semgrep (1.67.0) adapter implementing the ToolAdapter protocol."""

    @property
    def tool_version(self) -> ToolVersion:
        return ToolVersion(name="semgrep", version="1.67.0")

    async def analyze(self, artifact_path: str, limits: ToolLimits) -> ToolResult:
        """Run Semgrep on the artifact with the given limits.

        This is a stub: the real implementation runs the tool in a sandbox (#54).
        Tool output is structured as findings, not raw text (rule 1).
        """
        return ToolResult(
            tool=self.tool_version,
            findings=[],
            raw_hash="placeholder",
            exit_code=0,
        )
