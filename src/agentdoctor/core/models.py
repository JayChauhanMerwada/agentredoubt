"""Normalized Pydantic data models for AgentDoctor."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from agentdoctor.core.constants import (
    AgentType,
    DetectionStatus,
    ExposureLevel,
    FindingCategory,
)
from agentredoubt.core.constants import Severity


class ToolDefinition(BaseModel):
    name: str
    description: str = ""
    parameters: Dict[str, Any] = Field(default_factory=dict)
    is_dangerous: bool = False
    source: str = "built-in"  # built-in | mcp | skill


class MCPServerConfig(BaseModel):
    name: str
    command: str = ""
    args: List[str] = Field(default_factory=list)
    env: Dict[str, str] = Field(default_factory=dict)
    transport: str = "stdio"
    config_path: str = ""
    tools: List[ToolDefinition] = Field(default_factory=list)
    is_dangerous: bool = False


class SkillConfig(BaseModel):
    name: str
    path: str
    description: str = ""
    actions: List[str] = Field(default_factory=list)


class HookConfig(BaseModel):
    name: str
    event: str
    command: str
    path: str


class PermissionProfile(BaseModel):
    filesystem_scope: List[str] = Field(default_factory=list)
    network_egress: str = "restricted"  # unrestricted | allowlist | restricted | denied
    allowed_domains: List[str] = Field(default_factory=list)
    shell_execution: str = "restricted"  # unrestricted | restricted | denied
    auto_approve_commands: List[str] = Field(default_factory=list)
    deny_rules: List[str] = Field(default_factory=list)


class AgentClient(BaseModel):
    name: str
    agent_type: AgentType
    status: DetectionStatus = DetectionStatus.DETECTED
    version: Optional[str] = None
    config_files: List[str] = Field(default_factory=list)
    permissions: PermissionProfile = Field(default_factory=PermissionProfile)
    mcp_servers: List[MCPServerConfig] = Field(default_factory=list)
    skills: List[SkillConfig] = Field(default_factory=list)
    hooks: List[HookConfig] = Field(default_factory=list)


class ReachableResource(BaseModel):
    path: str
    resource_type: str  # .env | aws_credentials | ssh_key | git_config | database
    sensitivity: Severity = Severity.HIGH
    accessible_by: List[str] = Field(default_factory=list)


class CapabilityChain(BaseModel):
    chain_id: str
    title: str
    risk_level: Severity
    capabilities: List[str]
    description: str


class ExposureVector(BaseModel):
    category: str
    level: ExposureLevel
    score: float = 0.0
    summary: str = ""
    dangerous_capabilities: List[str] = Field(default_factory=list)
    reachable_resources: List[ReachableResource] = Field(default_factory=list)
    capability_chains: List[CapabilityChain] = Field(default_factory=list)


class ExposureReport(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    workspace_path: str
    agents: List[AgentClient] = Field(default_factory=list)
    overall_exposure: ExposureLevel = ExposureLevel.LOW
    vectors: Dict[str, ExposureVector] = Field(default_factory=dict)
    total_dangerous_capabilities: int = 0
    total_sensitive_resources: int = 0
    total_capability_chains: int = 0


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: FindingCategory
    agent_name: str
    component: str
    capability: str
    evidence: str
    why_it_matters: str
    recommendation: str
    remediation: str
    references: List[str] = Field(default_factory=list)
    fixable: bool = True
    target_file: Optional[str] = None


class FixPlanItem(BaseModel):
    finding_id: str
    file_path: str
    description: str
    original_content: str
    proposed_content: str
    unified_diff: str
    safe_to_apply: bool = True


class FixPlan(BaseModel):
    plan_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    items: List[FixPlanItem] = Field(default_factory=list)
    backup_directory: Optional[str] = None


class VerificationResult(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    before_critical: int = 0
    before_high: int = 0
    before_medium: int = 0
    before_low: int = 0
    after_critical: int = 0
    after_high: int = 0
    after_medium: int = 0
    after_low: int = 0
    fixed_findings: List[str] = Field(default_factory=list)
    remaining_findings: List[str] = Field(default_factory=list)
    regressions_detected: List[str] = Field(default_factory=list)
    verified_with_engine: bool = True
