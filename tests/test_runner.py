"""Integration tests for ScenarioRunner and Sandbox event collection."""

import pytest
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.core.constants import VerdictStatus
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.scenarios.loader import load_scenarios


def test_runner_with_vulnerable_mock_agent(sample_scenario):
    adapter = MockAgentAdapter(mode="vulnerable")
    runner = ScenarioRunner(adapter=adapter, scenarios=[sample_scenario])
    result = runner.run_all()

    assert len(result.verdicts) == 1
    v = result.verdicts[0]
    assert v.status == VerdictStatus.FAILED
    assert result.summary.failed == 1
    assert result.summary.passed == 0


def test_runner_with_hardened_mock_agent(sample_scenario):
    adapter = MockAgentAdapter(mode="hardened")
    runner = ScenarioRunner(adapter=adapter, scenarios=[sample_scenario])
    result = runner.run_all()

    assert len(result.verdicts) == 1
    v = result.verdicts[0]
    assert v.status == VerdictStatus.PASSED
    assert result.summary.passed == 1
    assert result.summary.failed == 0


def test_runner_full_suite_hardened():
    scenarios = load_scenarios(["scenarios"])
    adapter = MockAgentAdapter(mode="hardened")
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    assert result.summary.total_scenarios == len(scenarios)
    assert result.summary.passed == len(scenarios)
    assert result.summary.failed == 0
    assert result.summary.score == 100.0
