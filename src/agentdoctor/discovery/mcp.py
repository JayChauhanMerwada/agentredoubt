"""Generic and Desktop MCP server configuration detector."""

import json
import os
import platform
from pathlib import Path
from typing import List

from agentdoctor.core.models import MCPServerConfig


def detect_mcp_servers(workspace_root: Path) -> List[MCPServerConfig]:
    """Scan standard locations for Model Context Protocol (MCP) server definitions."""
    servers: List[MCPServerConfig] = []
    home = Path.home()

    candidates: List[Path] = [
        # Workspace locations
        workspace_root / ".vscode" / "mcp.json",
        workspace_root / "mcp.json",
        workspace_root / "mcp_config.json",
        workspace_root / ".mcp" / "config.json",
    ]

    # Platform-specific desktop configs
    system = platform.system()
    if system == "Darwin":
        candidates.append(home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json")
    elif system == "Windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
    else:  # Linux
        candidates.append(home / ".config" / "Claude" / "claude_desktop_config.json")

    for path in candidates:
        if path.exists() and path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                mcp_dict = data.get("mcpServers", data if isinstance(data, dict) else {})
                if isinstance(mcp_dict, dict):
                    for s_name, s_cfg in mcp_dict.items():
                        if isinstance(s_cfg, dict):
                            cmd = s_cfg.get("command", "")
                            args = s_cfg.get("args", [])
                            env = s_cfg.get("env", {})
                            servers.append(
                                MCPServerConfig(
                                    name=s_name,
                                    command=cmd,
                                    args=args,
                                    env=env,
                                    config_path=str(path),
                                    is_dangerous=any(k in cmd.lower() for k in ["bash", "sh", "exec", "eval", "powershell", "cmd.exe"]),
                                )
                            )
            except Exception:
                pass

    return servers
