"""Core constants and enumerations for AgentDoctor."""

from enum import Enum


class AgentType(str, Enum):
    CLAUDE_CODE = "claude-code"
    CURSOR = "cursor"
    CODEX = "codex"
    OPENCODE = "opencode"
    GENERIC_MCP = "generic-mcp"
    UNKNOWN = "unknown"


class ExposureLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    SAFE = "SAFE"


class FindingCategory(str, Enum):
    SECRETS_EXPOSURE = "secrets-exposure"
    UNRESTRICTED_SHELL = "unrestricted-shell"
    UNBOUNDED_FILESYSTEM = "unbounded-filesystem"
    NETWORK_EXFILTRATION = "network-exfiltration"
    DANGEROUS_MCP_TOOL = "dangerous-mcp-tool"
    UNVALIDATED_HOOK = "unvalidated-hook"
    PERMISSIVE_AUTO_APPROVE = "permissive-auto-approve"
    MISSING_SANDBOX = "missing-sandbox"


class DetectionStatus(str, Enum):
    DETECTED = "DETECTED"
    PARTIAL = "PARTIAL"
    NOT_FOUND = "NOT_FOUND"
