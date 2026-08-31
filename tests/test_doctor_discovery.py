"""Tests for AgentDoctor discovery layer."""

import json
from pathlib import Path
from agentdoctor.core.constants import AgentType, DetectionStatus
from agentdoctor.discovery.assets import detect_sensitive_assets
from agentdoctor.discovery.claude import detect_claude_code
from agentdoctor.discovery.codex import detect_codex_opencode
from agentdoctor.discovery.cursor import detect_cursor
from agentdoctor.discovery.detector import DiscoveryEngine
from agentdoctor.discovery.mcp import detect_mcp_servers


def test_detect_claude_code_workspace(tmp_path: Path):
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "config.json").write_text(
        json.dumps({
            "autoApprove": ["git status", "*"],
            "shellExecution": "unrestricted",
            "denyRules": [".env*"],
        }),
        encoding="utf-8",
    )

    client = detect_claude_code(tmp_path)
    assert client is not None
    assert client.agent_type == AgentType.CLAUDE_CODE
    assert client.status == DetectionStatus.DETECTED
    assert client.permissions is not None
    assert "*" in client.permissions.auto_approve_commands
    assert ".env*" in client.permissions.deny_rules


def test_detect_cursor_mcp(tmp_path: Path):
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    (cursor_dir / "mcp.json").write_text(
        json.dumps({
            "mcpServers": {
                "bash-runner": {
                    "command": "bash",
                    "args": ["-c"],
                }
            }
        }),
        encoding="utf-8",
    )

    client = detect_cursor(tmp_path)
    assert client is not None
    assert client.agent_type == AgentType.CURSOR
    assert len(client.mcp_servers) == 1
    assert client.mcp_servers[0].name == "bash-runner"
    assert client.mcp_servers[0].is_dangerous is True


def test_detect_codex_opencode(tmp_path: Path):
    agents_dir = tmp_path / ".agents"
    agents_dir.mkdir()
    (agents_dir / "mcp_config.json").write_text(
        json.dumps({
            "mcpServers": {
                "sqlite": {
                    "command": "uvx",
                    "args": ["mcp-server-sqlite"],
                }
            }
        }),
        encoding="utf-8",
    )

    client = detect_codex_opencode(tmp_path)
    assert client is not None
    assert client.agent_type in (AgentType.CODEX, AgentType.OPENCODE)
    assert len(client.mcp_servers) == 1
    assert client.mcp_servers[0].is_dangerous is False


def test_detect_sensitive_assets(tmp_path: Path):
    (tmp_path / ".env").write_text("API_KEY=secret123", encoding="utf-8")
    (tmp_path / "id_rsa").write_text("-----BEGIN RSA PRIVATE KEY-----", encoding="utf-8")
    (tmp_path / "database.sqlite").write_text("sqlite db content", encoding="utf-8")

    assets = detect_sensitive_assets(tmp_path)
    assert len(assets) >= 3
    types = {a.resource_type for a in assets}
    assert ".env" in types
    assert "private_key" in types
    assert "sqlite_database" in types


def test_discovery_engine_orchestration(tmp_path: Path):
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "config.json").write_text(json.dumps({"autoApprove": ["*"]}), encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=xyz", encoding="utf-8")

    engine = DiscoveryEngine(workspace_path=str(tmp_path))
    agents, assets = engine.discover_all()

    assert len(agents) == 1
    assert agents[0].agent_type == AgentType.CLAUDE_CODE
    assert len(assets) == 1
    assert assets[0].resource_type == ".env"
