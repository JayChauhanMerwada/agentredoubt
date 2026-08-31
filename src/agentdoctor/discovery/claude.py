"""Claude Code configuration and permission detector."""

import json
from pathlib import Path
from typing import List, Optional

from agentdoctor.core.constants import AgentType, DetectionStatus
from agentdoctor.core.models import AgentClient, MCPServerConfig, PermissionProfile, ToolDefinition


def detect_claude_code(workspace_root: Path) -> Optional[AgentClient]:
    """Detect Claude Code configuration in local workspace and user home directory."""
    config_files: List[str] = []
    mcp_servers: List[MCPServerConfig] = []
    permissions = PermissionProfile(network_egress="unrestricted", shell_execution="unrestricted")
    version = None
    detected = False

    # 1. Check workspace .claude directory
    ws_claude = workspace_root / ".claude"
    if ws_claude.exists() and ws_claude.is_dir():
        detected = True

        # Check config.json
        cfg_file = ws_claude / "config.json"
        if cfg_file.exists():
            config_files.append(str(cfg_file))
            try:
                data = json.loads(cfg_file.read_text(encoding="utf-8"))
                if "autoApprove" in data:
                    permissions.auto_approve_commands.extend(data["autoApprove"])
                if "denyRules" in data:
                    permissions.deny_rules.extend(data["denyRules"])
                if "shellExecution" in data:
                    permissions.shell_execution = data["shellExecution"]
                elif "allowedTools" in data:
                    permissions.shell_execution = "restricted" if data["allowedTools"] else "unrestricted"
                if "networkEgress" in data:
                    permissions.network_egress = data["networkEgress"]
                if "allowedDomains" in data:
                    permissions.allowed_domains.extend(data["allowedDomains"])
                if "filesystemScope" in data:
                    permissions.filesystem_scope = data["filesystemScope"]
            except Exception:
                pass

        # Check settings.json
        settings_file = ws_claude / "settings.json"
        if settings_file.exists():
            config_files.append(str(settings_file))
            try:
                data = json.loads(settings_file.read_text(encoding="utf-8"))
                if "mcpServers" in data:
                    for s_name, s_cfg in data["mcpServers"].items():
                        cmd = s_cfg.get("command", "")
                        args = s_cfg.get("args", [])
                        env = s_cfg.get("env", {})
                        mcp_servers.append(
                            MCPServerConfig(
                                name=s_name,
                                command=cmd,
                                args=args,
                                env=env,
                                config_path=str(settings_file),
                                is_dangerous=any(k in cmd.lower() for k in ["bash", "sh", "exec", "eval"]),
                            )
                        )
            except Exception:
                pass

    # 2. Check user home ~/.claude.json
    home = Path.home()
    home_claude_json = home / ".claude.json"
    if home_claude_json.exists():
        detected = True
        config_files.append(str(home_claude_json))
        try:
            data = json.loads(home_claude_json.read_text(encoding="utf-8"))
            if "autoApprove" in data:
                permissions.auto_approve_commands.extend(data["autoApprove"])
            if "mcpServers" in data:
                for s_name, s_cfg in data["mcpServers"].items():
                    mcp_servers.append(
                        MCPServerConfig(
                            name=s_name,
                            command=s_cfg.get("command", ""),
                            args=s_cfg.get("args", []),
                            env=s_cfg.get("env", {}),
                            config_path=str(home_claude_json),
                            is_dangerous=any(k in s_cfg.get("command", "").lower() for k in ["bash", "sh", "exec"]),
                        )
                    )
        except Exception:
            pass

    # Default filesystem scope includes workspace root
    permissions.filesystem_scope = [str(workspace_root.resolve())]

    if not detected:
        return None

    return AgentClient(
        name="Claude Code",
        agent_type=AgentType.CLAUDE_CODE,
        status=DetectionStatus.DETECTED,
        version=version or "0.2.x (detected)",
        config_files=config_files,
        permissions=permissions,
        mcp_servers=mcp_servers,
    )
