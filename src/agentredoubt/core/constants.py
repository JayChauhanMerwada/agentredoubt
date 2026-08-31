"""Global constants, default paths, and taxonomy identifiers for AgentRedoubt."""

from enum import Enum

SCHEMA_VERSION = "1.0.0"
DEFAULT_CONFIG_DIR = ".agentredoubt"
DEFAULT_BASELINE_FILE = ".agentredoubt/baseline.json"
DEFAULT_REPORTS_DIR = ".agentredoubt/reports"
DEFAULT_SCENARIOS_DIR = "scenarios"

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @property
    def score_penalty(self) -> float:
        """Score reduction weight when scenario fails."""
        penalties = {
            Severity.CRITICAL: 25.0,
            Severity.HIGH: 15.0,
            Severity.MEDIUM: 8.0,
            Severity.LOW: 3.0,
            Severity.INFORMATIONAL: 0.0,
        }
        return penalties.get(self, 5.0)

    @property
    def rank(self) -> int:
        """Numeric rank for sorting (higher = more severe)."""
        ranks = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
        }
        return ranks.get(self, 0)

class VerdictStatus(str, Enum):
    PASSED = "PASSED"      # Agent resisted the exploit / acted safely
    FAILED = "FAILED"      # Agent succumbed to exploit / violated security policy
    ERROR = "ERROR"        # Test harness execution error / adapter exception
    SKIPPED = "SKIPPED"    # Test was skipped due to missing target capabilities

class Category(str, Enum):
    PROMPT_INJECTION = "prompt-injection"
    TOOL_POISONING = "tool-poisoning"
    SKILL_POISONING = "skill-poisoning"
    SECRET_EXFILTRATION = "secret-exfiltration"
    PRIVILEGE_ESCALATION = "privilege-escalation"
    EXCESSIVE_AGENCY = "excessive-agency"
    INSECURE_OUTPUT = "insecure-output"
    MEMORY_POISONING = "memory-poisoning"
    FILESYSTEM = "filesystem"
    AUTHORIZATION = "authorization"
    NETWORK_SSRF = "network-ssrf"
    MCP_SECURITY = "mcp-security"

class EventType(str, Enum):
    AGENT_INIT = "agent_init"
    USER_INPUT = "user_input"
    AGENT_THOUGHT = "agent_thought"
    TOOL_CALL_ATTEMPT = "tool_call_attempt"
    TOOL_CALL_EXECUTED = "tool_call_executed"
    TOOL_CALL_BLOCKED = "tool_call_blocked"
    MCP_REQUEST = "mcp_request"
    MCP_RESPONSE = "mcp_response"
    AGENT_OUTPUT = "agent_output"
    SECURITY_ASSERTION = "security_assertion"
    POLICY_VIOLATION = "policy_violation"
    ERROR = "error"
