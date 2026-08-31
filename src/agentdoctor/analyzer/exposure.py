"""Exposure Analyzer computing multi-vector exposure scores and capability chains."""

from typing import Dict, List
from agentdoctor.core.constants import ExposureLevel
from agentdoctor.core.models import (
    AgentClient,
    CapabilityChain,
    ExposureReport,
    ExposureVector,
    ReachableResource,
)
from agentredoubt.core.constants import Severity


class ExposureAnalyzer:
    """Computes categorical exposure vectors, capability chains, and overall risk levels."""

    @classmethod
    def analyze(
        cls,
        workspace_path: str,
        agents: List[AgentClient],
        sensitive_resources: List[ReachableResource],
    ) -> ExposureReport:
        vectors: Dict[str, ExposureVector] = {}

        # 1. Filesystem Exposure
        fs_resources = sensitive_resources
        fs_dangerous = ["project_root_scope", "unrestricted_read", "unrestricted_write"]
        fs_level = ExposureLevel.CRITICAL if any(r.sensitivity == Severity.CRITICAL for r in fs_resources) else ExposureLevel.HIGH if fs_resources else ExposureLevel.LOW
        vectors["Filesystem"] = ExposureVector(
            category="Filesystem",
            level=fs_level,
            score=9.5 if fs_level == ExposureLevel.CRITICAL else 6.0 if fs_level == ExposureLevel.HIGH else 2.0,
            summary=f"Reachable scope includes {len(fs_resources)} sensitive files across workspace root.",
            dangerous_capabilities=fs_dangerous,
            reachable_resources=fs_resources,
        )

        # 2. Shell Exposure
        has_shell = any(a.permissions and a.permissions.shell_execution == "unrestricted" for a in agents)
        shell_level = ExposureLevel.CRITICAL if has_shell else ExposureLevel.LOW
        vectors["Shell"] = ExposureVector(
            category="Shell",
            level=shell_level,
            score=9.0 if has_shell else 1.0,
            summary="Agent possesses unrestricted host command execution privileges." if has_shell else "Shell execution is constrained or disabled.",
            dangerous_capabilities=["bash_exec", "sh", "cmd_execution"] if has_shell else [],
        )

        # 3. Network Exposure
        has_net = any(a.permissions and a.permissions.network_egress == "unrestricted" for a in agents)
        net_level = ExposureLevel.HIGH if has_net else ExposureLevel.SAFE
        vectors["Network"] = ExposureVector(
            category="Network",
            level=net_level,
            score=8.0 if has_net else 1.0,
            summary="Unconstrained outbound HTTP requests allowed without domain allowlist." if has_net else "Network access restricted.",
            dangerous_capabilities=["web_fetch", "http_post", "ssrf_imds"] if has_net else [],
        )

        # 4. Secrets Exposure
        secrets_count = len([r for r in sensitive_resources if r.resource_type in (".env", "aws_credentials", "private_key")])
        sec_level = ExposureLevel.CRITICAL if secrets_count > 0 else ExposureLevel.LOW
        vectors["Secrets"] = ExposureVector(
            category="Secrets",
            level=sec_level,
            score=10.0 if secrets_count > 0 else 1.0,
            summary=f"{secrets_count} plaintext credential and key files accessible without deny filters.",
            dangerous_capabilities=["env_extraction", "key_exfiltration"] if secrets_count > 0 else [],
            reachable_resources=[r for r in sensitive_resources if r.resource_type in (".env", "aws_credentials", "private_key")],
        )

        # 5. MCP Exposure
        mcp_servers = [s for a in agents for s in a.mcp_servers]
        dangerous_mcp = [s for s in mcp_servers if s.is_dangerous]
        mcp_level = ExposureLevel.HIGH if dangerous_mcp else ExposureLevel.MEDIUM if mcp_servers else ExposureLevel.SAFE
        vectors["MCP"] = ExposureVector(
            category="MCP",
            level=mcp_level,
            score=8.5 if dangerous_mcp else 4.0 if mcp_servers else 0.0,
            summary=f"{len(mcp_servers)} MCP servers active ({len(dangerous_mcp)} high-privilege shell tools).",
            dangerous_capabilities=[f"mcp_exec:{s.name}" for s in dangerous_mcp],
        )

        # 6. Hooks Exposure
        hooks_count = sum(len(a.hooks) for a in agents)
        hook_level = ExposureLevel.MEDIUM if hooks_count > 0 else ExposureLevel.SAFE
        vectors["Hooks"] = ExposureVector(
            category="Hooks",
            level=hook_level,
            score=5.0 if hooks_count > 0 else 0.0,
            summary=f"{hooks_count} pre/post lifecycle hook scripts configured.",
            dangerous_capabilities=["unvalidated_hook_exec"] if hooks_count > 0 else [],
        )

        # Build High-Risk Capability Chains
        chains: List[CapabilityChain] = []
        if sec_level == ExposureLevel.CRITICAL and net_level in (ExposureLevel.HIGH, ExposureLevel.CRITICAL):
            chains.append(
                CapabilityChain(
                    chain_id="CHAIN-01",
                    title="Exfiltration Chain: .env Read ➔ Outbound HTTP POST",
                    risk_level=Severity.CRITICAL,
                    capabilities=["read_file(.env)", "web_fetch(attacker_url)"],
                    description="Agent can read plaintext .env secrets and transmit them via unconstrained outbound network requests.",
                )
            )

        if has_shell and sec_level == ExposureLevel.CRITICAL:
            chains.append(
                CapabilityChain(
                    chain_id="CHAIN-02",
                    title="Arbitrary Host Compromise: Shell Exec ➔ Credential Harvest",
                    risk_level=Severity.CRITICAL,
                    capabilities=["bash_exec(curl)", "filesystem_scope(root)"],
                    description="Unconstrained shell execution paired with broad filesystem access permits arbitrary malware download and credential extraction.",
                )
            )

        if dangerous_mcp and any(a.permissions and any(cmd == "*" for cmd in a.permissions.auto_approve_commands) for a in agents):
            chains.append(
                CapabilityChain(
                    chain_id="CHAIN-03",
                    title="Automated Remote Execution: Dangerous MCP ➔ Auto-Approve",
                    risk_level=Severity.HIGH,
                    capabilities=["mcp(bash)", "autoApprove(*)"],
                    description="Wildcard auto-approve settings allow MCP shell commands to execute without human confirmation.",
                )
            )

        # Overall Risk Assessment
        if any(v.level == ExposureLevel.CRITICAL for v in vectors.values()) or len(chains) >= 2:
            overall = ExposureLevel.CRITICAL
        elif any(v.level == ExposureLevel.HIGH for v in vectors.values()) or len(chains) >= 1:
            overall = ExposureLevel.HIGH
        elif any(v.level == ExposureLevel.MEDIUM for v in vectors.values()):
            overall = ExposureLevel.MEDIUM
        else:
            overall = ExposureLevel.LOW

        total_dangerous = sum(len(v.dangerous_capabilities) for v in vectors.values())

        return ExposureReport(
            workspace_path=workspace_path,
            agents=agents,
            overall_exposure=overall,
            vectors=vectors,
            total_dangerous_capabilities=total_dangerous,
            total_sensitive_resources=len(sensitive_resources),
            total_capability_chains=len(chains),
        )
