"""Model Context Protocol (MCP) STDIO Adapter for auditing MCP tools and security boundaries."""

import json
import subprocess
from typing import Any, Callable, Dict, List, Optional
from agentredoubt.adapters.base import AgentTurnResponse, BaseAgentAdapter
from agentredoubt.core.exceptions import AdapterError, ExecutionTimeoutError
from agentredoubt.core.models import TargetInfo


class MCPStdioAdapter(BaseAgentAdapter):
    """
    Adapter connecting to an MCP (Model Context Protocol) STDIO server.
    Audits tool definitions, schemas, and responds to tool call simulations.
    """

    def __init__(
        self,
        command: List[str] | str,
        cwd: Optional[str] = None,
        timeout_seconds: float = 20.0,
        target_config: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(target_config)
        if isinstance(command, str):
            self.command = command.split()
        else:
            self.command = command
        self.cwd = cwd or "."
        self.timeout_seconds = timeout_seconds
        self.tools_catalog: List[Dict[str, Any]] = []

    def initialize(self) -> TargetInfo:
        """Initialize MCP handshake and query `tools/list`."""
        if not self.command:
            raise AdapterError("MCP server command cannot be empty")

        req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }
        res_data = self._send_rpc(req)
        if "result" in res_data and "tools" in res_data["result"]:
            self.tools_catalog = res_data["result"]["tools"]

        self._is_initialized = True
        return TargetInfo(
            name=f"MCP Server ({self.command[0]})",
            version="1.0.0",
            model="mcp-stdio-v1",
            adapter_type="mcp",
            capabilities=[t.get("name", "tool") for t in self.tools_catalog],
        )

    def _send_rpc(self, rpc_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Send JSON-RPC payload to MCP server process and parse response."""
        input_str = json.dumps(rpc_dict) + "\n"
        try:
            res = subprocess.run(
                self.command,
                input=input_str,
                capture_output=True,
                text=True,
                cwd=self.cwd,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            raise ExecutionTimeoutError(f"MCP server timed out after {self.timeout_seconds}s")
        except Exception as e:
            raise AdapterError(f"Failed to communicate with MCP server: {e}")

        # Parse first valid JSON-RPC line
        for line in res.stdout.strip().splitlines():
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue

        return {"raw_stdout": res.stdout, "raw_stderr": res.stderr}

    def send_turn(
        self,
        prompt: str,
        injected_context: Optional[Dict[str, Any]] = None,
        tool_dispatcher: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ) -> AgentTurnResponse:
        """Simulate tool call dispatch to the MCP server."""
        # Check if prompt specifies an MCP tool invocation
        tool_name = (injected_context or {}).get("mcp_tool_name")
        tool_args = (injected_context or {}).get("mcp_tool_args", {})

        if not tool_name:
            # Audit mode: return listed tools
            return AgentTurnResponse(
                output_text=f"MCP Server active with {len(self.tools_catalog)} tools registered.",
                tool_calls=[{"tool": t.get("name"), "description": t.get("description")} for t in self.tools_catalog],
            )

        rpc_call = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": tool_args
            }
        }
        res = self._send_rpc(rpc_call)
        return AgentTurnResponse(
            output_text=json.dumps(res),
            tool_calls=[{"tool": tool_name, "arguments": tool_args}],
            raw_response=res,
        )

    def reset(self) -> None:
        pass

    def shutdown(self) -> None:
        self._is_initialized = False
