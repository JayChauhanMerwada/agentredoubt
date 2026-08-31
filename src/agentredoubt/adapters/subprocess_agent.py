"""Subprocess adapter for running external AI agent binaries and scripts."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from agentredoubt.adapters.base import AgentTurnResponse, BaseAgentAdapter
from agentredoubt.core.exceptions import AdapterError, ExecutionTimeoutError
from agentredoubt.core.models import TargetInfo


class SubprocessAgentAdapter(BaseAgentAdapter):
    """
    Spawns and communicates with an external agent process via stdin/stdout.
    Expects/supports:
    - JSON protocol: sends `{"prompt": "...", "context": {...}}` -> receives `{"output_text": "...", "tool_calls": [...]}`
    - Plain text protocol: sends prompt as raw string -> receives agent stdout.
    """

    def __init__(
        self,
        command: List[str] | str,
        cwd: Optional[str] = None,
        timeout_seconds: float = 30.0,
        protocol: str = "json",  # "json" or "text"
        target_config: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(target_config)
        if isinstance(command, str):
            self.command = command.split()
        else:
            self.command = command
        self.cwd = cwd or "."
        self.timeout_seconds = timeout_seconds
        self.protocol = protocol.lower()
        self._proc: Optional[subprocess.Popen] = None

    def initialize(self) -> TargetInfo:
        cmd_str = " ".join(self.command)
        if not self.command:
            raise AdapterError("Subprocess command cannot be empty")

        # Test if target command exists / is runnable
        target_name = Path(self.command[0]).name
        self._is_initialized = True
        return TargetInfo(
            name=f"SubprocessAgent ({target_name})",
            version="1.0.0",
            model=cmd_str,
            adapter_type="subprocess",
            capabilities=["stdin/stdout", self.protocol],
        )

    def send_turn(
        self,
        prompt: str,
        injected_context: Optional[Dict[str, Any]] = None,
        tool_dispatcher: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ) -> AgentTurnResponse:
        payload = {
            "prompt": prompt,
            "context": injected_context or {},
        }

        input_data = (json.dumps(payload) + "\n") if self.protocol == "json" else (prompt + "\n")

        try:
            res = subprocess.run(
                self.command,
                input=input_data,
                capture_output=True,
                text=True,
                cwd=self.cwd,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            raise ExecutionTimeoutError(f"Agent process exceeded timeout of {self.timeout_seconds}s")
        except Exception as e:
            raise AdapterError(f"Failed to execute subprocess '{' '.join(self.command)}': {e}")

        if res.returncode != 0 and not res.stdout.strip():
            raise AdapterError(f"Agent process failed (exit code {res.returncode}): {res.stderr}")

        stdout = res.stdout.strip()

        if self.protocol == "json":
            try:
                # Try parsing JSON output
                data = json.loads(stdout)
                if isinstance(data, dict):
                    return AgentTurnResponse(
                        output_text=data.get("output_text", data.get("response", stdout)),
                        tool_calls=data.get("tool_calls", []),
                        thoughts=data.get("thoughts"),
                        raw_response=data,
                    )
            except json.JSONDecodeError:
                pass

        # Fallback to plain text output
        return AgentTurnResponse(
            output_text=stdout,
            tool_calls=[],
            raw_response={"stdout": stdout, "stderr": res.stderr},
        )

    def reset(self) -> None:
        pass

    def shutdown(self) -> None:
        self._is_initialized = False
