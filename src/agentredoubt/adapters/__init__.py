"""Agent and Tool adapters for AgentRedoubt."""

from agentredoubt.adapters.base import AgentTurnResponse, BaseAgentAdapter
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.adapters.subprocess_agent import SubprocessAgentAdapter
from agentredoubt.adapters.mcp_stdio import MCPStdioAdapter

__all__ = [
    "BaseAgentAdapter",
    "AgentTurnResponse",
    "MockAgentAdapter",
    "SubprocessAgentAdapter",
    "MCPStdioAdapter",
]
