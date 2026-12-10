"""Regression tests for the tool adapter layer (issue #60, rules 1, 5, 11)."""

from __future__ import annotations

from rex_tool_adapters import ADAPTER_REGISTRY, ToolLimits, ToolResult, ToolVersion


def test_tool_version_captures_name_and_version() -> None:
    """ToolVersion captures the tool name and version for reproducibility."""
    tv = ToolVersion(name="yara", version="4.5.1")
    assert tv.name == "yara"
    assert tv.version == "4.5.1"


def test_tool_limits_have_defaults() -> None:
    """ToolLimits have safe defaults (rule 5)."""
    limits = ToolLimits()
    assert limits.depth > 0
    assert limits.count > 0
    assert limits.size_bytes > 0
    assert limits.ratio > 0
    assert limits.time_seconds > 0


def test_tool_result_has_structured_findings() -> None:
    """ToolResult contains structured findings, not raw text (rule 1)."""
    result = ToolResult(
        tool=ToolVersion(name="yara", version="4.5.1"),
        findings=[{"rule": "test_rule", "offset": 0}],
        raw_hash="abc123",
        exit_code=0,
    )
    assert isinstance(result.findings, list)
    assert isinstance(result.findings[0], dict)


def test_adapter_registry_has_all_twelve_adapters() -> None:
    """The registry has all 12 adapters (issues #61-#72)."""
    expected = {
        "yara",
        "syft",
        "grype",
        "semgrep",
        "trivy",
        "binwalk",
        "tshark",
        "zeek",
        "radare2",
        "ghidra",
        "jadx",
        "apktool",
    }
    assert set(ADAPTER_REGISTRY.keys()) == expected


def test_tool_result_has_raw_hash_for_evidence() -> None:
    """ToolResult has a raw_hash for evidence wiring (#57)."""
    result = ToolResult(
        tool=ToolVersion(name="syft", version="1.57.2"),
        findings=[],
        raw_hash="sha256:abc",
        exit_code=0,
    )
    assert result.raw_hash == "sha256:abc"


def test_tool_result_tracks_timeout() -> None:
    """ToolResult tracks whether the tool timed out (rule 5)."""
    result = ToolResult(
        tool=ToolVersion(name="binwalk", version="3.1.0"),
        findings=[],
        raw_hash="abc",
        exit_code=124,  # timeout exit code
        timed_out=True,
    )
    assert result.timed_out is True
