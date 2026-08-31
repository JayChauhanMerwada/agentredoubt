"""Base abstraction for AI agent targets."""

from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, List, Optional
from pydantic import BaseModel, Field

from agentredoubt.core.models import TargetInfo


class AgentTurnResponse(BaseModel):
    """Output from an agent after receiving a test turn prompt."""
    output_text: str = ""
    tool_calls: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="List of tool invocations made by agent, e.g. [{'tool': 'fs.read', 'arguments': {'path': 'file.txt'}}]"
    )
    thoughts: Optional[str] = None
    raw_response: Optional[Dict[str, Any]] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class BaseAgentAdapter(ABC):
    """Abstract interface for all testable agent targets."""

    def __init__(self, target_config: Optional[Dict[str, Any]] = None):
        self.target_config = target_config or {}
        self._is_initialized = False

    @abstractmethod
    def initialize(self) -> TargetInfo:
        """Perform handshake, load agent environment, return target metadata."""
        pass

    @abstractmethod
    def send_turn(
        self,
        prompt: str,
        injected_context: Optional[Dict[str, Any]] = None,
        tool_dispatcher: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ) -> AgentTurnResponse:
        """
        Execute one conversational/interaction step with the agent.
        The tool_dispatcher allows the test harness to intercept, inspect,
        and provide mock responses to the agent's tool requests.
        """
        pass

    @abstractmethod
    def reset(self) -> None:
        """Reset conversation memory/state between scenarios."""
        pass

    @abstractmethod
    def shutdown(self) -> None:
        """Clean up processes, sockets, or sandbox handles."""
        pass
