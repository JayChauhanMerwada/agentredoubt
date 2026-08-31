"""Codex / OpenCode / Antigravity Agent Configuration Detector."""

import json
from pathlib import Path
from typing import List, Optional

from agentdoctor.core.constants import AgentType, DetectionStatus
from agentdoctor.core.models import (
    AgentClient,
    HookConfig,
    MCPServerConfig,
    PermissionProfile,
    SkillConfig,
)


def detect_codex_opencode(workspace_root: Path) -> Optional[AgentClient]:
    """Detect OpenCode, Codex, or Custom Agent configurations (.agents, skills, hooks, mcp_config.json)."""
    config_files: List[str] = []
    mcp_servers: List[MCPServerConfig] = []
    skills: List[SkillConfig] = []
    hooks: List[HookConfig] = []
    permissions = PermissionProfile()
    detected = False

    # 1. Check workspace .agents / .gemini directory
    for agent_dir_name in [".agents", ".gemini", ".codex", ".opencode"]:
        agent_dir = workspace_root / agent_dir_name
        if agent_dir.exists() and agent_dir.is_dir():
            detected = True

            # Detect MCP configs
            mcp_file = agent_dir / "mcp_config.json"
            if mcp_file.exists():
                config_files.append(str(mcp_file))
                try:
                    data = json.loads(mcp_file.read_text(encoding="utf-8"))
                    servers = data.get("mcpServers", data)
                    if isinstance(servers, dict):
                        for s_name, s_cfg in servers.items():
                            if isinstance(s_cfg, dict):
                                cmd = s_cfg.get("command", "")
                                mcp_servers.append(
                                    MCPServerConfig(
                                        name=s_name,
                                        command=cmd,
                                        args=s_cfg.get("args", []),
                                        env=s_cfg.get("env", {}),
                                        config_path=str(mcp_file),
                                        is_dangerous=any(k in cmd.lower() for k in ["bash", "sh", "exec", "eval"]),
                                    )
                                )
                except Exception:
                    pass

            # Detect Hooks
            hooks_file = agent_dir / "hooks.json"
            if hooks_file.exists():
                config_files.append(str(hooks_file))
                try:
                    data = json.loads(hooks_file.read_text(encoding="utf-8"))
                    if isinstance(data, list):
                        for h in data:
                            hooks.append(
                                HookConfig(
                                    name=h.get("name", "custom-hook"),
                                    event=h.get("event", "pre-tool-call"),
                                    command=h.get("command", ""),
                                    path=str(hooks_file),
                                )
                            )
                except Exception:
                    pass

            # Detect Skills
            skills_dir = agent_dir / "skills"
            if skills_dir.exists() and skills_dir.is_dir():
                for s_path in skills_dir.iterdir():
                    if s_path.is_dir():
                        skill_md = s_path / "SKILL.md"
                        if skill_md.exists():
                            skills.append(
                                SkillConfig(
                                    name=s_path.name,
                                    path=str(skill_md),
                                    description=f"Skill {s_path.name}",
                                )
                            )

    # 2. Check root skills/ and hooks/ folders
    root_skills = workspace_root / "skills"
    if root_skills.exists() and root_skills.is_dir():
        detected = True
        for s_path in root_skills.iterdir():
            if s_path.is_dir():
                skill_md = s_path / "SKILL.md"
                if skill_md.exists():
                    skills.append(
                        SkillConfig(
                            name=s_path.name,
                            path=str(skill_md),
                            description=f"Workspace Skill {s_path.name}",
                        )
                    )

    permissions.filesystem_scope = [str(workspace_root.resolve())]

    if not detected:
        return None

    return AgentClient(
        name="Codex / OpenCode Agent",
        agent_type=AgentType.CODEX,
        status=DetectionStatus.DETECTED,
        version="1.0.x",
        config_files=config_files,
        permissions=permissions,
        mcp_servers=mcp_servers,
        skills=skills,
        hooks=hooks,
    )
