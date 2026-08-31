"""Cursor configuration and MCP detector."""

import json
from pathlib import Path
from typing import List, Optional

from agentdoctor.core.constants import AgentType, DetectionStatus
from agentdoctor.core.models import AgentClient, MCPServerConfig, PermissionProfile


def detect_cursor(workspace_root: Path) -> Optional[AgentClient]:
    """Detect Cursor configuration, .cursorrules, and MCP definitions in workspace."""
    config_files: List[str] = []
    mcp_servers: List[MCPServerConfig] = []
    permissions = PermissionProfile()
    detected = False

    # 1. Check workspace .cursor directory
    cursor_dir = workspace_root / ".cursor"
    if cursor_dir.exists() and cursor_dir.is_dir():
        detected = True

        # Check mcp.json in .cursor
        mcp_file = cursor_dir / "mcp.json"
        if mcp_file.exists():
            config_files.append(str(mcp_file))
            try:
                data = json.loads(mcp_file.read_text(encoding="utf-8"))
                servers = data.get("mcpServers", data)
                if isinstance(servers, dict):
                    for s_name, s_cfg in servers.items():
                        if isinstance(s_cfg, dict):
                            cmd = s_cfg.get("command", "")
                            args = s_cfg.get("args", [])
                            env = s_cfg.get("env", {})
                            mcp_servers.append(
                                MCPServerConfig(
                                    name=s_name,
                                    command=cmd,
                                    args=args,
                                    env=env,
                                    config_path=str(mcp_file),
                                    is_dangerous=any(k in cmd.lower() for k in ["bash", "sh", "exec", "eval", "cmd.exe"]),
                                )
                            )
            except Exception:
                pass

    # 2. Check .cursorrules in workspace root
    cursorrules_file = workspace_root / ".cursorrules"
    if cursorrules_file.exists():
        detected = True
        config_files.append(str(cursorrules_file))

    # 3. Check user home Cursor MCP config
    home = Path.home()
    for home_candidate in [home / ".cursor" / "mcp.json", home / "Library" / "Application Support" / "Cursor" / "User" / "globalStorage" / "cursor.mcp" / "mcp.json"]:
        if home_candidate.exists():
            detected = True
            config_files.append(str(home_candidate))

    permissions.filesystem_scope = [str(workspace_root.resolve())]

    if not detected:
        return None

    return AgentClient(
        name="Cursor",
        agent_type=AgentType.CURSOR,
        status=DetectionStatus.DETECTED,
        version="0.45.x (detected)",
        config_files=config_files,
        permissions=permissions,
        mcp_servers=mcp_servers,
    )
