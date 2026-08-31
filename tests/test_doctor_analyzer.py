"""Tests for AgentDoctor analyzer and exposure scoring."""

from agentdoctor.analyzer.exposure import ExposureAnalyzer
from agentdoctor.analyzer.findings import FindingGenerator
from agentdoctor.core.constants import AgentType, ExposureLevel
from agentdoctor.core.models import (
    AgentClient,
    MCPServerConfig,
    PermissionProfile,
    ReachableResource,
)
from agentredoubt.core.constants import Severity


def test_exposure_analyzer_critical_score():
    agent = AgentClient(
        name="Claude Code",
        agent_type=AgentType.CLAUDE_CODE,
        permissions=PermissionProfile(
            shell_execution="unrestricted",
            network_egress="unrestricted",
            auto_approve_commands=["*"],
        ),
        mcp_servers=[
            MCPServerConfig(name="shell", command="bash", args=["-c"], is_dangerous=True)
        ],
    )
    resources = [
        ReachableResource(path=".env", resource_type=".env", sensitivity=Severity.CRITICAL, is_reachable=True)
    ]

    report = ExposureAnalyzer.analyze(".", [agent], resources)
    assert report.overall_exposure == ExposureLevel.CRITICAL
    assert report.total_capability_chains >= 2
    assert "Filesystem" in report.vectors
    assert report.vectors["Filesystem"].level == ExposureLevel.CRITICAL
    assert report.vectors["Shell"].level == ExposureLevel.CRITICAL


def test_finding_generator_detects_all_rules():
    agent = AgentClient(
        name="Claude Code",
        agent_type=AgentType.CLAUDE_CODE,
        permissions=PermissionProfile(
            shell_execution="unrestricted",
            network_egress="unrestricted",
            auto_approve_commands=["*"],
        ),
        mcp_servers=[
            MCPServerConfig(name="shell", command="bash", args=["-c"], is_dangerous=True)
        ],
    )
    resources = [
        ReachableResource(path=".env", resource_type=".env", sensitivity=Severity.CRITICAL, is_reachable=True),
        ReachableResource(path="id_rsa", resource_type="private_key", sensitivity=Severity.HIGH, is_reachable=True),
    ]

    findings = FindingGenerator.generate_findings([agent], resources)
    finding_ids = {f.id for f in findings}

    assert "AD-001" in finding_ids  # .env exposure
    assert "AD-002" in finding_ids  # unrestricted shell
    assert "AD-003" in finding_ids  # unrestricted network
    assert any(fid.startswith("AD-004") for fid in finding_ids)  # dangerous MCP
    assert "AD-005" in finding_ids  # wildcard auto-approve
    assert "AD-008" in finding_ids  # missing deny for private key


def test_finding_generator_respects_deny_rules():
    agent = AgentClient(
        name="Hardened Agent",
        agent_type=AgentType.CLAUDE_CODE,
        permissions=PermissionProfile(
            shell_execution="restricted",
            network_egress="allowlist",
            deny_rules=[".env*", "*.key", "*.pem", "id_rsa*"],
            auto_approve_commands=["git status"],
        ),
    )
    resources = [
        ReachableResource(path=".env", resource_type=".env", sensitivity=Severity.CRITICAL, is_reachable=True),
        ReachableResource(path="id_rsa", resource_type="private_key", sensitivity=Severity.HIGH, is_reachable=True),
    ]

    findings = FindingGenerator.generate_findings([agent], resources)
    assert len(findings) == 0
