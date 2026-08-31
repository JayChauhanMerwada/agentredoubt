"""Discovery Engine orchestrator for AgentDoctor."""

from pathlib import Path
from typing import Dict, List, Tuple

from agentdoctor.core.constants import AgentType, DetectionStatus
from agentdoctor.core.models import AgentClient, MCPServerConfig, ReachableResource
from agentdoctor.discovery.assets import detect_sensitive_assets
from agentdoctor.discovery.claude import detect_claude_code
from agentdoctor.discovery.codex import detect_codex_opencode
from agentdoctor.discovery.cursor import detect_cursor
from agentdoctor.discovery.mcp import detect_mcp_servers


class DiscoveryEngine:
    """Orchestrates multi-agent, MCP, and asset discovery across the workspace."""

    def __init__(self, workspace_path: str = "."):
        self.workspace_root = Path(workspace_path).resolve()

    def discover_all(self) -> Tuple[List[AgentClient], List[ReachableResource]]:
        """Run all detectors and return detected agent profiles and reachable sensitive resources."""
        agents: List[AgentClient] = []

        # 1. Claude Code
        claude_client = detect_claude_code(self.workspace_root)
        if claude_client:
            agents.append(claude_client)

        # 2. Cursor
        cursor_client = detect_cursor(self.workspace_root)
        if cursor_client:
            agents.append(cursor_client)

        # 3. Codex / OpenCode
        codex_client = detect_codex_opencode(self.workspace_root)
        if codex_client:
            agents.append(codex_client)

        # 4. Generic MCP Servers (consolidate if not attached to an agent)
        standalone_mcp = detect_mcp_servers(self.workspace_root)
        if standalone_mcp:
            attached_mcp_names = {s.name for a in agents for s in a.mcp_servers}
            unattached = [s for s in standalone_mcp if s.name not in attached_mcp_names]
            if unattached:
                agents.append(
                    AgentClient(
                        name="Standalone MCP Host",
                        agent_type=AgentType.GENERIC_MCP,
                        status=DetectionStatus.DETECTED,
                        mcp_servers=unattached,
                    )
                )

        # 5. If no specific agent directory is found, generate default workspace agent profile
        if not agents:
            agents.append(
                AgentClient(
                    name="Default Workspace Agent",
                    agent_type=AgentType.UNKNOWN,
                    status=DetectionStatus.PARTIAL,
                    version="unmanaged",
                    config_files=[],
                    permissions=None,
                )
            )

        # 6. Discover sensitive reachable assets
        sensitive_assets = detect_sensitive_assets(self.workspace_root)

        return agents, sensitive_assets
