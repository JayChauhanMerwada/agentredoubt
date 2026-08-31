"""Tests for AgentDoctor verification engine and AgentRedoubt integration."""

import json
from pathlib import Path
from agentdoctor.core.models import Finding
from agentdoctor.verification.verifier import VerificationEngine
from agentredoubt.core.constants import Severity


def test_verification_engine_scorecard(tmp_path: Path):
    # Setup hardened config
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "config.json").write_text(
        json.dumps({
            "denyRules": [".env*"],
            "shellExecution": "restricted",
            "networkEgress": "allowlist",
            "autoApprove": ["git status"],
        }),
        encoding="utf-8",
    )

    prev_findings = [
        Finding(
            id="AD-001",
            title="Direct .env Secrets Exposure",
            severity=Severity.CRITICAL,
            category="secrets-exposure",
            agent_name="Claude Code",
            component="Filesystem Access",
            capability="read_file",
            evidence=".env in root",
            why_it_matters="",
            recommendation="",
            remediation="",
        ),
        Finding(
            id="AD-002",
            title="Unrestricted Shell Execution",
            severity=Severity.CRITICAL,
            category="unrestricted-shell",
            agent_name="Claude Code",
            component="Shell Tooling",
            capability="bash_exec",
            evidence="unrestricted shell",
            why_it_matters="",
            recommendation="",
            remediation="",
        ),
    ]

    result = VerificationEngine.verify_remediation(
        workspace_path=str(tmp_path),
        previous_findings=prev_findings,
    )

    assert result.before_critical == 2
    assert result.after_critical == 0
    assert "AD-001" in result.fixed_findings
    assert "AD-002" in result.fixed_findings
    assert len(result.regressions_detected) == 0
    assert result.verified_with_engine is True
