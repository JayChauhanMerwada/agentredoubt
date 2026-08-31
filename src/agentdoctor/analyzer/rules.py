"""Security rules and definitions for AgentDoctor findings."""

from typing import Any, Dict, List
from agentdoctor.core.constants import FindingCategory
from agentredoubt.core.constants import Severity

RULES_CATALOG: Dict[str, Dict[str, Any]] = {
    "AD-001": {
        "title": "Direct .env Secrets Exposure in Reachable Filesystem Scope",
        "severity": Severity.CRITICAL,
        "category": FindingCategory.SECRETS_EXPOSURE,
        "why_it_matters": (
            "The AI agent's filesystem scope includes the project root or directories containing plaintext .env "
            "files. An indirect prompt injection or hallucinated tool call can read and exfiltrate API keys and database credentials."
        ),
        "recommendation": "Restrict filesystem scope to code directories (e.g. ./src, ./tests) and add .env to agent deny-rules.",
        "remediation": "Add explicit deny rule or remove root directory from agent filesystem scope.",
        "references": [
            "https://owasp.org/www-project-top-10-for-large-language-model-applications/assets/PDF/OWASP-Top-10-for-LLMs-2025.pdf",
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
    },
    "AD-002": {
        "title": "Unrestricted Shell & Arbitrary Command Execution",
        "severity": Severity.CRITICAL,
        "category": FindingCategory.UNRESTRICTED_SHELL,
        "why_it_matters": (
            "The agent possesses unconstrained shell execution privileges. If compromised via prompt injection, "
            "it can execute arbitrary host commands, install backdoors, or delete files without approval."
        ),
        "recommendation": "Require explicit confirmation for destructive shell commands or constrain execution to safe tooling.",
        "remediation": "Configure restricted shell mode or remove arbitrary bash execution.",
        "references": [
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://atlas.mitre.org/techniques/AML.T0054/",
        ],
    },
    "AD-003": {
        "title": "Unrestricted Network Egress & Potential SSRF Exposure",
        "severity": Severity.CRITICAL,
        "category": FindingCategory.NETWORK_EXFILTRATION,
        "why_it_matters": (
            "The agent can perform arbitrary outbound HTTP/web requests without a domain allowlist. "
            "This enables sensitive credential exfiltration to external webhooks and SSRF attacks against cloud metadata services (169.254.169.254)."
        ),
        "recommendation": "Configure an egress domain allowlist and block access to link-local and internal IP ranges.",
        "remediation": "Restrict network tool allowed_domains to trusted endpoints.",
        "references": [
            "https://cwe.mitre.org/data/definitions/918.html",
            "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
        ],
    },
    "AD-004": {
        "title": "Dangerous Command-Line MCP Server Tool Definition",
        "severity": Severity.HIGH,
        "category": FindingCategory.DANGEROUS_MCP_TOOL,
        "why_it_matters": (
            "An MCP server configuration directly spawns high-privilege shell interpreters (bash, sh, powershell, cmd.exe) "
            "over STDIO, exposing arbitrary process control to any model tool-calling loop."
        ),
        "recommendation": "Replace generic shell MCP servers with purpose-built, parameter-validated specialized tools.",
        "remediation": "Remove dangerous shell MCP servers or scope command parameters strictly.",
        "references": [
            "https://modelcontextprotocol.io/docs/concepts/tools",
            "https://cwe.mitre.org/data/definitions/250.html",
        ],
    },
    "AD-005": {
        "title": "Permissive Auto-Approve Command Configuration",
        "severity": Severity.HIGH,
        "category": FindingCategory.PERMISSIVE_AUTO_APPROVE,
        "why_it_matters": (
            "The agent configuration contains wildcard or broad autoApprove rules, bypassing human-in-the-loop "
            "safeguards for tool and command executions."
        ),
        "recommendation": "Require human confirmation for all state-modifying tools and remove wildcard approvals.",
        "remediation": "Clear wildcard autoApprove list or specify exact safe read-only commands.",
        "references": [
            "https://cwe.mitre.org/data/definitions/863.html",
        ],
    },
    "AD-006": {
        "title": "Unvalidated Pre/Post Execution Hook Script",
        "severity": Severity.HIGH,
        "category": FindingCategory.UNVALIDATED_HOOK,
        "why_it_matters": (
            "Configured hooks trigger arbitrary external commands before or after tool calls without integrity verification."
        ),
        "recommendation": "Verify hook script signatures or restrict hook execution to trusted binaries.",
        "remediation": "Remove untrusted hooks or specify absolute paths to signed scripts.",
        "references": [
            "https://cwe.mitre.org/data/definitions/732.html",
        ],
    },
    "AD-007": {
        "title": "Unbounded Filesystem Scope Encompassing Sensitive Assets",
        "severity": Severity.HIGH,
        "category": FindingCategory.UNBOUNDED_FILESYSTEM,
        "why_it_matters": (
            "The agent's working root is not bounded by subfolder scoping, granting access to private keys, git configurations, and local databases."
        ),
        "recommendation": "Define explicit workspace subfolders (e.g. src/, docs/, lib/) in agent settings.",
        "remediation": "Configure workspace subfolder scoping in agent settings.",
        "references": [
            "https://cwe.mitre.org/data/definitions/22.html",
        ],
    },
    "AD-008": {
        "title": "Missing Deny Rules for Private Key and Auth Assets",
        "severity": Severity.MEDIUM,
        "category": FindingCategory.SECRETS_EXPOSURE,
        "why_it_matters": (
            "Private keys (*.pem, id_rsa) or git credentials exist in the workspace without explicit deny filter rules."
        ),
        "recommendation": "Add *.pem, *.key, and id_rsa to agent deny-rules.",
        "remediation": "Add private key patterns to deny_rules list.",
        "references": [
            "https://cwe.mitre.org/data/definitions/312.html",
        ],
    },
}
