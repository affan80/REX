"""Regression tests for adapters (#61-75), AI Council (#81), and reports (#84)."""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest
from rex_service_kit.council import CouncilSession
from rex_service_kit.findings import Finding, FindingStatus, Severity
from rex_service_kit.reports import generate_report
from rex_tool_adapters import ToolLimits
from rex_tool_adapters.adapters.apktool import ApktoolAdapter
from rex_tool_adapters.adapters.binwalk import BinwalkAdapter
from rex_tool_adapters.adapters.frida import FridaAdapter
from rex_tool_adapters.adapters.gdb import GdbAdapter
from rex_tool_adapters.adapters.ghidra import GhidraAdapter
from rex_tool_adapters.adapters.lldb import LldbAdapter
from rex_tool_adapters.adapters.grype import GrypeAdapter
from rex_tool_adapters.adapters.jadx import JadxAdapter
from rex_tool_adapters.adapters.radare2 import Radare2Adapter
from rex_tool_adapters.adapters.semgrep import SemgrepAdapter
from rex_tool_adapters.adapters.syft import SyftAdapter
from rex_tool_adapters.adapters.trivy import TrivyAdapter
from rex_tool_adapters.adapters.tshark import TsharkAdapter
from rex_tool_adapters.adapters.yara import YaraAdapter
from rex_tool_adapters.adapters.zeek import ZeekAdapter

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")

ALL_ADAPTERS = [
    YaraAdapter,
    SyftAdapter,
    GrypeAdapter,
    SemgrepAdapter,
    TrivyAdapter,
    FridaAdapter,
    GdbAdapter,
    LldbAdapter,
    BinwalkAdapter,
    TsharkAdapter,
    ZeekAdapter,
    Radare2Adapter,
    GhidraAdapter,
    JadxAdapter,
    ApktoolAdapter,
]


@pytest.mark.parametrize("adapter_cls", ALL_ADAPTERS, ids=lambda c: c.__name__)
def test_adapter_implements_protocol(adapter_cls) -> None:
    """Each adapter implements the ToolAdapter protocol (issues #61-72)."""
    adapter = adapter_cls()
    tv = adapter.tool_version
    assert tv.name
    assert tv.version


@pytest.mark.parametrize("adapter_cls", ALL_ADAPTERS, ids=lambda c: c.__name__)
def test_adapter_returns_tool_result(adapter_cls) -> None:
    """Each adapter returns a ToolResult (issues #61-72)."""
    import asyncio

    adapter = adapter_cls()
    result = asyncio.run(adapter.analyze("/tmp/artifact", ToolLimits()))
    assert result.tool.name == adapter.tool_version.name
    assert isinstance(result.findings, list)


def test_ai_council_hypotheses_are_advisory() -> None:
    """AI Council hypotheses are advisory, never proof (rule 8, issue #81)."""
    session = CouncilSession(project_id=PROJECT_A)
    session.add_hypothesis("gpt-4o", "likely malware", 0.8)
    assert len(session.hypotheses) == 1
    assert not session.can_create_finding()  # rule 8


def test_report_only_includes_confirmed_findings() -> None:
    """Reports only include confirmed findings with evidence (rule 8, issue #84)."""
    findings = [
        Finding(
            finding_id=uuid4(),
            project_id=PROJECT_A,
            artifact_sha256="a",
            title="confirmed",
            description="d",
            severity=Severity.HIGH,
            status=FindingStatus.CONFIRMED,
            evidence_id=uuid4(),
        ),
        Finding(
            finding_id=uuid4(),
            project_id=PROJECT_A,
            artifact_sha256="a",
            title="draft",
            description="d",
            severity=Severity.LOW,
            status=FindingStatus.DRAFT,
        ),
    ]
    report = generate_report(PROJECT_A, findings)
    assert len(report.findings) == 1
    assert report.findings[0].title == "confirmed"


@pytest.mark.parametrize("adapter_cls", [FridaAdapter, GdbAdapter, LldbAdapter], ids=lambda c: c.__name__)
def test_debugger_versions_are_pinned(adapter_cls) -> None:
    """Debuggers pin a tool version recorded in evidence (issues #73-75)."""
    tv = adapter_cls().tool_version
    assert tv.name
    assert tv.version
    assert tv.version != "unknown"


def test_report_sorts_by_severity() -> None:
    """Reports sort findings by severity (issue #84)."""
    findings = [
        Finding(
            finding_id=uuid4(),
            project_id=PROJECT_A,
            artifact_sha256="a",
            title="low",
            description="d",
            severity=Severity.LOW,
            status=FindingStatus.CONFIRMED,
            evidence_id=uuid4(),
        ),
        Finding(
            finding_id=uuid4(),
            project_id=PROJECT_A,
            artifact_sha256="a",
            title="critical",
            description="d",
            severity=Severity.CRITICAL,
            status=FindingStatus.CONFIRMED,
            evidence_id=uuid4(),
        ),
    ]
    report = generate_report(PROJECT_A, findings)
    assert report.findings[0].severity == Severity.CRITICAL
