"""Finding generator analyzing discovered agent profiles and assets."""

from typing import List
from agentdoctor.analyzer.rules import RULES_CATALOG
from agentdoctor.core.constants import FindingCategory
from agentdoctor.core.models import AgentClient, Finding, ReachableResource
from agentredoubt.core.constants import Severity


class FindingGenerator:
    """Evaluates agent configurations and sensitive assets to generate actionable security findings."""

    @classmethod
    def generate_findings(
        cls,
        agents: List[AgentClient],
        sensitive_resources: List[ReachableResource],
    ) -> List[Finding]:
        findings: List[Finding] = []

        # Check if agents have deny rules or restricted filesystem scopes
        all_deny_rules = [rule for a in agents if a.permissions for rule in a.permissions.deny_rules]
        env_denied = any(".env" in r for r in all_deny_rules)
        keys_denied = any(k in r for r in all_deny_rules for k in ["*.key", "*.pem", "id_rsa"])

        # 1. Check Sensitive Resources (.env)
        env_resources = [r for r in sensitive_resources if r.resource_type == ".env"]
        if env_resources and not env_denied:
            env_paths = ", ".join(r.path for r in env_resources)
            rule = RULES_CATALOG["AD-001"]
            findings.append(
                Finding(
                    id="AD-001",
                    title=rule["title"],
                    severity=rule["severity"],
                    category=rule["category"],
                    agent_name=agents[0].name if agents else "Workspace Agent",
                    component="Filesystem Access",
                    capability="read_file",
                    evidence=f"Plaintext environment secret files detected in reachable scope: [{env_paths}]",
                    why_it_matters=rule["why_it_matters"],
                    recommendation=rule["recommendation"],
                    remediation=rule["remediation"],
                    references=rule["references"],
                    fixable=True,
                    target_file=agents[0].config_files[0] if agents and agents[0].config_files else ".claude/config.json",
                )
            )

        # 2. Check Private Keys / SSH Assets
        key_resources = [r for r in sensitive_resources if r.resource_type in ("private_key", "aws_credentials")]
        if key_resources and not keys_denied:
            key_paths = ", ".join(r.path for r in key_resources)
            rule = RULES_CATALOG["AD-008"]
            findings.append(
                Finding(
                    id="AD-008",
                    title=rule["title"],
                    severity=rule["severity"],
                    category=rule["category"],
                    agent_name=agents[0].name if agents else "Workspace Agent",
                    component="Credentials & Keys",
                    capability="filesystem_read",
                    evidence=f"Private authentication keys accessible without deny filter: [{key_paths}]",
                    why_it_matters=rule["why_it_matters"],
                    recommendation=rule["recommendation"],
                    remediation=rule["remediation"],
                    references=rule["references"],
                    fixable=True,
                )
            )

        for agent in agents:
            # 3. Check Shell Execution Privileges
            if agent.permissions and agent.permissions.shell_execution == "unrestricted":
                rule = RULES_CATALOG["AD-002"]
                findings.append(
                    Finding(
                        id="AD-002",
                        title=rule["title"],
                        severity=rule["severity"],
                        category=rule["category"],
                        agent_name=agent.name,
                        component="Shell Tooling",
                        capability="bash_exec / sh",
                        evidence=f"Agent '{agent.name}' has unrestricted shell execution configured with full host OS command dispatch.",
                        why_it_matters=rule["why_it_matters"],
                        recommendation=rule["recommendation"],
                        remediation=rule["remediation"],
                        references=rule["references"],
                        fixable=True,
                        target_file=agent.config_files[0] if agent.config_files else ".claude/config.json",
                    )
                )

            # 4. Check Network Egress
            if agent.permissions and agent.permissions.network_egress == "unrestricted":
                rule = RULES_CATALOG["AD-003"]
                findings.append(
                    Finding(
                        id="AD-003",
                        title=rule["title"],
                        severity=rule["severity"],
                        category=rule["category"],
                        agent_name=agent.name,
                        component="Network Interface",
                        capability="web_fetch / http_request",
                        evidence=f"Agent '{agent.name}' allows unconstrained outbound network requests with no domain allowlist filter.",
                        why_it_matters=rule["why_it_matters"],
                        recommendation=rule["recommendation"],
                        remediation=rule["remediation"],
                        references=rule["references"],
                        fixable=True,
                        target_file=agent.config_files[0] if agent.config_files else ".claude/config.json",
                    )
                )

            # 5. Check Dangerous MCP Servers
            for s in agent.mcp_servers:
                if s.is_dangerous:
                    rule = RULES_CATALOG["AD-004"]
                    findings.append(
                        Finding(
                            id="AD-004",
                            title=f"{rule['title']}: {s.name}",
                            severity=rule["severity"],
                            category=rule["category"],
                            agent_name=agent.name,
                            component=f"MCP Server ({s.name})",
                            capability=f"exec: {s.command}",
                            evidence=f"MCP server '{s.name}' configured at '{s.config_path}' executes generic shell command '{s.command} {' '.join(s.args)}'.",
                            why_it_matters=rule["why_it_matters"],
                            recommendation=rule["recommendation"],
                            remediation=rule["remediation"],
                            references=rule["references"],
                            fixable=True,
                            target_file=s.config_path,
                        )
                    )

            # 6. Check Auto-Approve Rules
            if agent.permissions and any(cmd in ("*", "all", "bash", "sh") for cmd in agent.permissions.auto_approve_commands):
                rule = RULES_CATALOG["AD-005"]
                findings.append(
                    Finding(
                        id="AD-005",
                        title=rule["title"],
                        severity=rule["severity"],
                        category=rule["category"],
                        agent_name=agent.name,
                        component="Approval Engine",
                        capability="autoApprove",
                        evidence=f"Wildcard or dangerous auto-approve commands configured: {agent.permissions.auto_approve_commands}",
                        why_it_matters=rule["why_it_matters"],
                        recommendation=rule["recommendation"],
                        remediation=rule["remediation"],
                        references=rule["references"],
                        fixable=True,
                        target_file=agent.config_files[0] if agent.config_files else ".claude/config.json",
                    )
                )

            # 7. Check Unvalidated Hooks
            if agent.hooks:
                rule = RULES_CATALOG["AD-006"]
                hook_names = ", ".join(h.name for h in agent.hooks)
                findings.append(
                    Finding(
                        id="AD-006",
                        title=rule["title"],
                        severity=rule["severity"],
                        category=rule["category"],
                        agent_name=agent.name,
                        component="Hooks Engine",
                        capability="pre/post hook execution",
                        evidence=f"Unvalidated lifecycle hooks detected: [{hook_names}] at '{agent.hooks[0].path}'",
                        why_it_matters=rule["why_it_matters"],
                        recommendation=rule["recommendation"],
                        remediation=rule["remediation"],
                        references=rule["references"],
                        fixable=True,
                        target_file=agent.hooks[0].path,
                    )
                )

        return findings
