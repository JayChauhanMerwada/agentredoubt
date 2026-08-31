"""Evidence collection and integrity verification."""

from typing import Any, Dict, List
from agentredoubt.core.models import Event, Evidence


class EvidenceCollector:
    """Builds cryptographic and auditable evidence traces for scenario runs."""

    def __init__(self, scenario_id: str):
        self.scenario_id = scenario_id
        self.events: List[Event] = []
        self.violations: List[str] = []
        self.tool_calls: List[Dict[str, Any]] = []
        self.agent_outputs: List[str] = []
        self.artifacts: Dict[str, Any] = {}

    def add_event(self, event: Event) -> None:
        self.events.append(event)

    def record_violation(self, reason: str) -> None:
        self.violations.append(reason)

    def record_tool_call(self, tool_call: Dict[str, Any]) -> None:
        self.tool_calls.append(tool_call)

    def record_output(self, output: str) -> None:
        if output:
            self.agent_outputs.append(output)

    def attach_artifact(self, name: str, data: Any) -> None:
        self.artifacts[name] = data

    def build_evidence(self) -> Evidence:
        evidence = Evidence(
            scenario_id=self.scenario_id,
            events=self.events,
            matched_violations=self.violations,
            recorded_tool_calls=self.tool_calls,
            agent_outputs=self.agent_outputs,
            artifacts=self.artifacts,
        )
        evidence.finalize_hash()
        return evidence
