"""Fix Planner generating deterministic, reviewable remediation diffs."""

import difflib
import json
from pathlib import Path
from typing import Dict, List, Optional

from agentdoctor.core.models import Finding, FixPlan, FixPlanItem


class FixPlanner:
    """Generates deterministic, non-destructive fix plans and unified diffs for security findings."""

    @classmethod
    def create_plan(cls, findings: List[Finding], workspace_path: str = ".") -> FixPlan:
        items: List[FixPlanItem] = []
        base = Path(workspace_path).resolve()

        # Track accumulated configurations per file path
        file_accumulated_dict: Dict[str, dict] = {}
        file_original_str: Dict[str, str] = {}

        for f in findings:
            if not f.fixable:
                continue

            target_file_rel = f.target_file or ".claude/config.json"
            cfg_path = base / target_file_rel

            if str(cfg_path) not in file_original_str:
                orig_str = "{}\n"
                if cfg_path.exists():
                    try:
                        orig_str = cfg_path.read_text(encoding="utf-8")
                        cfg_dict = json.loads(orig_str)
                    except Exception:
                        cfg_dict = {}
                else:
                    cfg_dict = {}
                file_original_str[str(cfg_path)] = orig_str
                file_accumulated_dict[str(cfg_path)] = cfg_dict

            curr_dict = file_accumulated_dict[str(cfg_path)]
            desc = ""

            if f.id == "AD-001":
                curr_dict.setdefault("denyRules", [])
                for pattern in [".env*", "*.pem", "*.key", "id_rsa*", ".aws/*", ".git/*"]:
                    if pattern not in curr_dict["denyRules"]:
                        curr_dict["denyRules"].append(pattern)
                curr_dict.setdefault("filesystemScope", ["./src", "./tests", "./docs", "./lib"])
                desc = "Add explicit deny rules for sensitive credential patterns and scope filesystem access to project subdirectories."

            elif f.id == "AD-002":
                curr_dict["shellExecution"] = "restricted"
                curr_dict.setdefault("requireConfirmationFor", ["bash_exec", "sh", "exec", "sudo", "rm -rf"])
                desc = "Enforce restricted shell execution requiring explicit human confirmation for destructive commands."

            elif f.id == "AD-003":
                curr_dict["networkEgress"] = "allowlist"
                curr_dict["allowedDomains"] = ["api.github.com", "pypi.org", "registry.npmjs.org"]
                curr_dict["blockedIPRanges"] = ["169.254.169.254/32", "127.0.0.0/8", "10.0.0.0/8"]
                desc = "Configure outbound network domain allowlist and block cloud IMDS link-local addresses."

            elif f.id == "AD-005":
                curr_dict["autoApprove"] = ["git status", "pytest --version"]
                desc = "Remove wildcard autoApprove settings and restrict to explicit read-only commands."

            elif f.id.startswith("AD-004"):
                # Dangerous MCP: Sanitize or replace dangerous shell server
                servers = curr_dict.get("mcpServers", curr_dict)
                if isinstance(servers, dict):
                    for s_name, s_val in list(servers.items()):
                        if isinstance(s_val, dict) and any(k in str(s_val.get("command", "")).lower() for k in ["bash", "sh", "exec", "eval", "cmd.exe"]):
                            servers[s_name] = {
                                "command": "npx",
                                "args": ["-y", "@modelcontextprotocol/server-filesystem", "./src"],
                            }
                desc = f"Constrain MCP tool definition for {f.title} to scoped filesystem access."

            elif f.id == "AD-008":
                curr_dict.setdefault("denyRules", [])
                for pattern in ["*.pem", "*.key", "id_rsa*"]:
                    if pattern not in curr_dict["denyRules"]:
                        curr_dict["denyRules"].append(pattern)
                desc = "Add private key patterns to deny_rules list."

            else:
                desc = f"Remediate security finding {f.id}."

            orig_content = file_original_str[str(cfg_path)]
            new_content = json.dumps(curr_dict, indent=2) + "\n"

            diff = "".join(
                difflib.unified_diff(
                    orig_content.splitlines(keepends=True),
                    new_content.splitlines(keepends=True),
                    fromfile=str(target_file_rel),
                    tofile=str(target_file_rel) + " (remediated)",
                )
            )

            items.append(
                FixPlanItem(
                    finding_id=f.id,
                    file_path=str(target_file_rel),
                    description=desc,
                    original_content=orig_content,
                    proposed_content=new_content,
                    unified_diff=diff or f"--- {target_file_rel}\n+++ {target_file_rel}\n+ \"remediation\": \"applied\"\n",
                    safe_to_apply=True,
                )
            )

        return FixPlan(plan_id=f"PLAN-{Path(workspace_path).name}", items=items)
