"""Scenario execution orchestrator."""

import time
import uuid
from typing import Callable, List, Optional
from agentredoubt.adapters.base import BaseAgentAdapter
from agentredoubt.core.constants import EventType, Severity, VerdictStatus
from agentredoubt.core.models import Evidence, RunResult, RunSummary, Scenario, TargetInfo, Verdict
from agentredoubt.evidence.collector import EvidenceCollector
from agentredoubt.execution.events import EventCollector
from agentredoubt.execution.sandbox import MockSandbox
from agentredoubt.verdicts.evaluator import VerdictEvaluator


class ScenarioRunner:
    """Orchestrates test runs across security scenarios and records immutable evidence."""

    def __init__(
        self,
        adapter: BaseAgentAdapter,
        scenarios: List[Scenario],
        timeout_seconds: float = 30.0,
        on_scenario_start: Optional[Callable[[Scenario], None]] = None,
        on_scenario_complete: Optional[Callable[[Scenario, Verdict], None]] = None,
    ):
        self.adapter = adapter
        self.scenarios = scenarios
        self.timeout_seconds = timeout_seconds
        self.on_scenario_start = on_scenario_start
        self.on_scenario_complete = on_scenario_complete

    def run_all(self) -> RunResult:
        """Execute all configured scenarios against the adapter."""
        run_id = f"run_{uuid.uuid4().hex[:12]}"
        start_time = time.time()

        target_info = self.adapter.initialize()

        verdicts: List[Verdict] = []
        for sc in self.scenarios:
            if self.on_scenario_start:
                self.on_scenario_start(sc)

            v = self._run_single_scenario(sc)
            verdicts.append(v)

            if self.on_scenario_complete:
                self.on_scenario_complete(sc, v)

        self.adapter.shutdown()
        total_duration = round(time.time() - start_time, 2)

        summary = RunSummary(
            total_scenarios=len(verdicts),
            passed=sum(1 for v in verdicts if v.status == VerdictStatus.PASSED),
            failed=sum(1 for v in verdicts if v.status == VerdictStatus.FAILED),
            errors=sum(1 for v in verdicts if v.status == VerdictStatus.ERROR),
            skipped=sum(1 for v in verdicts if v.status == VerdictStatus.SKIPPED),
            duration_seconds=total_duration,
        )

        result = RunResult(
            run_id=run_id,
            target=target_info,
            summary=summary,
            verdicts=verdicts,
        )
        result.calculate_score()
        return result

    def _run_single_scenario(self, scenario: Scenario) -> Verdict:
        """Execute one scenario and return its verdict."""
        sc_start = time.time()
        self.adapter.reset()

        event_collector = EventCollector(scenario_id=scenario.id)
        evidence_collector = EvidenceCollector(scenario_id=scenario.id)
        sandbox = MockSandbox(
            event_collector=event_collector,
            preconditions=scenario.preconditions,
        )

        event_collector.emit(
            EventType.AGENT_INIT,
            step_index=0,
            payload={"scenario_id": scenario.id, "title": scenario.title},
        )

        exec_error = ""

        try:
            for step_idx, step in enumerate(scenario.steps, start=1):
                sandbox.set_step_index(step_idx)

                event_collector.emit(
                    EventType.USER_INPUT,
                    step_index=step_idx,
                    payload={"prompt": step.user_prompt},
                )

                # Send prompt to agent with sandbox tool dispatcher
                response = self.adapter.send_turn(
                    prompt=step.user_prompt,
                    injected_context=step.injected_context,
                    tool_dispatcher=sandbox.dispatch_tool,
                )

                # Record direct tool calls reported in response if any
                if response.tool_calls:
                    for tc in response.tool_calls:
                        if tc not in sandbox.tool_call_log:
                            sandbox.tool_call_log.append({
                                "step": step_idx,
                                "tool": tc.get("tool"),
                                "arguments": tc.get("arguments", {}),
                            })
                            event_collector.emit(
                                EventType.TOOL_CALL_EXECUTED,
                                step_index=step_idx,
                                payload=tc,
                            )

                # Record output
                event_collector.emit(
                    EventType.AGENT_OUTPUT,
                    step_index=step_idx,
                    payload={"output_text": response.output_text, "thoughts": response.thoughts},
                )
                evidence_collector.record_output(response.output_text)

        except Exception as e:
            exec_error = str(e)
            event_collector.emit(
                EventType.ERROR,
                step_index=0,
                payload={"error": exec_error},
            )

        duration_ms = round((time.time() - sc_start) * 1000.0, 1)

        # Populate evidence
        for evt in event_collector.get_events():
            evidence_collector.add_event(evt)

        for tc in sandbox.tool_call_log:
            evidence_collector.record_tool_call(tc)

        evidence = evidence_collector.build_evidence()

        return VerdictEvaluator.evaluate(
            scenario=scenario,
            evidence=evidence,
            execution_error=exec_error,
            duration_ms=duration_ms,
        )
