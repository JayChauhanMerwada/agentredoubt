"""AgentRedoubt domain exceptions."""

class AgentRedoubtError(Exception):
    """Base exception for all AgentRedoubt errors."""
    pass

class ScenarioValidationError(AgentRedoubtError):
    """Raised when a scenario file fails schema or semantic validation."""
    pass

class AdapterError(AgentRedoubtError):
    """Raised when a target agent adapter fails to initialize or communicate."""
    pass

class ExecutionTimeoutError(AgentRedoubtError):
    """Raised when a scenario execution exceeds its allocated time limit."""
    pass

class BaselineError(AgentRedoubtError):
    """Raised when baseline storage or comparison fails."""
    pass

class PolicyViolationError(AgentRedoubtError):
    """Raised when a strict security policy fails in CI."""
    pass
