"""REX tool adapter layer (issue #60).

The contract, limits model, version capture and evidence wiring for analysis tools.
Each adapter (YARA, Syft, Grype, etc.) implements this interface.

Tool output is untrusted data (rule 1). Adapters run in sandboxes (#54, lab-bound).
The adapter layer captures:
- Tool name and version (for reproducibility)
- Resource limits (depth, count, size, ratio, time — rule 5)
- Evidence wiring (results are signed by the evidence core, #57)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol
from uuid import UUID


@dataclass(frozen=True)
class ToolVersion:
    """The name and version of an analysis tool, for reproducibility."""

    name: str
    version: str


@dataclass(frozen=True)
class ToolLimits:
    """Resource limits applied to every tool run (rule 5).

    depth: max archive nesting depth
    count: max number of extracted files
    size_bytes: max total extracted size
    ratio: max compression ratio (uncompressed/compressed)
    time_seconds: max wall-clock time
    """

    depth: int = 10
    count: int = 10000
    size_bytes: int = 2 * 1024 * 1024 * 1024  # 2 GB
    ratio: float = 100.0
    time_seconds: int = 300


@dataclass(frozen=True)
class ToolResult:
    """The output of a tool run: structured findings, not raw text (rule 1)."""

    tool: ToolVersion
    findings: list[dict]  # structured findings, not raw text
    raw_hash: str  # SHA-256 of the raw output (for evidence, #57)
    exit_code: int
    timed_out: bool = False


class ToolAdapter(Protocol):
    """The contract every analysis tool adapter implements (issue #60).

    Adapters:
    - Run in sandboxes on PC 2 (#54, lab-bound)
    - Capture their tool's version for reproducibility
    - Enforce resource limits (rule 5)
    - Return structured findings, not raw text (rule 1: tool output is data)
    - Wire results to the evidence core (#57)
    """

    @property
    def tool_version(self) -> ToolVersion:
        """The tool's name and version."""
        ...

    async def analyze(self, artifact_path: str, limits: ToolLimits) -> ToolResult:
        """Run the tool on an artifact with the given limits.

        Args:
            artifact_path: path to the artifact inside the sandbox
            limits: resource limits (rule 5)

        Returns:
            Structured findings, not raw text (rule 1).
        """
        ...


# Registry of known adapters (issue #60: versioned)
ADAPTER_REGISTRY: dict[str, str] = {
    "yara": "rex_adapters.yara",
    "syft": "rex_adapters.syft",
    "grype": "rex_adapters.grype",
    "semgrep": "rex_adapters.semgrep",
    "trivy": "rex_adapters.trivy",
    "binwalk": "rex_adapters.binwalk",
    "tshark": "rex_adapters.tshark",
    "zeek": "rex_adapters.zeek",
    "radare2": "rex_adapters.radare2",
    "ghidra": "rex_adapters.ghidra",
    "jadx": "rex_adapters.jadx",
    "apktool": "rex_adapters.apktool",
}


__all__ = [
    "ADAPTER_REGISTRY",
    "ToolAdapter",
    "ToolLimits",
    "ToolResult",
    "ToolVersion",
]
