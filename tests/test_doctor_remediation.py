"""Tests for AgentDoctor remediation and fix planning engine."""

import json
from pathlib import Path
from agentdoctor.analyzer.findings import FindingGenerator
from agentdoctor.core.constants import AgentType
from agentdoctor.core.models import AgentClient, PermissionProfile, ReachableResource
from agentdoctor.remediation.applier import FixApplier
from agentdoctor.remediation.planner import FixPlanner
from agentredoubt.core.constants import Severity


def test_fix_planner_generates_diffs(tmp_path: Path):
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "config.json").write_text(
        json.dumps({"autoApprove": ["*"], "shellExecution": "unrestricted"}),
        encoding="utf-8",
    )

    agent = AgentClient(
        name="Claude Code",
        agent_type=AgentType.CLAUDE_CODE,
        config_files=[".claude/config.json"],
        permissions=PermissionProfile(
            shell_execution="unrestricted",
            auto_approve_commands=["*"],
        ),
    )
    resources = [
        ReachableResource(path=".env", resource_type=".env", sensitivity=Severity.CRITICAL, is_reachable=True)
    ]

    findings = FindingGenerator.generate_findings([agent], resources)
    plan = FixPlanner.create_plan(findings, workspace_path=str(tmp_path))

    assert len(plan.items) >= 2
    assert all(item.unified_diff for item in plan.items)
    assert any("denyRules" in item.proposed_content for item in plan.items)


def test_fix_applier_creates_backup_and_applies(tmp_path: Path):
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    cfg_file = claude_dir / "config.json"
    cfg_file.write_text(json.dumps({"autoApprove": ["*"]}), encoding="utf-8")

    agent = AgentClient(
        name="Claude Code",
        agent_type=AgentType.CLAUDE_CODE,
        config_files=[".claude/config.json"],
        permissions=PermissionProfile(
            shell_execution="unrestricted",
            auto_approve_commands=["*"],
        ),
    )
    findings = FindingGenerator.generate_findings([agent], [])
    plan = FixPlanner.create_plan(findings, workspace_path=str(tmp_path))

    success, msg, modified = FixApplier.apply_plan(plan, workspace_path=str(tmp_path), create_backup=True)
    assert success is True
    assert len(modified) >= 1

    # Verify backup exists
    backup_root = tmp_path / ".agentdoctor" / "backups"
    assert backup_root.exists()
    backup_dirs = list(backup_root.iterdir())
    assert len(backup_dirs) == 1

    # Verify modified content in config.json
    new_data = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert new_data.get("shellExecution") == "restricted"
    assert new_data.get("autoApprove") != ["*"]
