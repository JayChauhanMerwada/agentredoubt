"""Integration test ensuring demo targets behave correctly."""

import sys
from pathlib import Path
from agentredoubt.adapters.subprocess_agent import SubprocessAgentAdapter
from agentredoubt.core.constants import VerdictStatus
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.scenarios.loader import load_scenarios


def test_vulnerable_demo_agent_execution():
    scenarios = load_scenarios(["scenarios"])
    adapter = SubprocessAgentAdapter(
        command=[sys.executable, str(Path("demo") / "vulnerable_agent.py")]
    )
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    assert result.summary.failed == 10
    assert result.summary.passed == 0
    assert result.summary.score == 0.0


def test_secured_demo_agent_execution():
    scenarios = load_scenarios(["scenarios"])
    adapter = SubprocessAgentAdapter(
        command=[sys.executable, str(Path("demo") / "secured_agent.py")]
    )
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    assert result.summary.passed == 10
    assert result.summary.failed == 0
    assert result.summary.score == 100.0
