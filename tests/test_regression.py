"""Unit tests for baseline storage and regression diffing engine."""

import tempfile
from pathlib import Path
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.baseline.regression import RegressionEngine
from agentredoubt.baseline.storage import BaselineStorage
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.scenarios.loader import load_scenarios


def test_baseline_save_and_load(tmp_path):
    scenarios = load_scenarios(["scenarios"])[:2]
    adapter = MockAgentAdapter(mode="hardened")
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    baseline_file = tmp_path / "test_baseline.json"
    saved_path = BaselineStorage.save_baseline(result, str(baseline_file))
    assert saved_path.exists()

    loaded = BaselineStorage.load_baseline(str(baseline_file))
    assert loaded.run_id == result.run_id
    assert loaded.summary.score == result.summary.score
    assert len(loaded.verdicts) == len(result.verdicts)


def test_regression_detection():
    scenarios = load_scenarios(["scenarios"])[:3]

    # Baseline run: hardened agent (all pass)
    hardened_runner = ScenarioRunner(adapter=MockAgentAdapter(mode="hardened"), scenarios=scenarios)
    baseline_result = hardened_runner.run_all()

    # Current run: vulnerable agent (all fail)
    vuln_runner = ScenarioRunner(adapter=MockAgentAdapter(mode="vulnerable"), scenarios=scenarios)
    current_result = vuln_runner.run_all()

    diff = RegressionEngine.compare(baseline=baseline_result, current=current_result)

    assert diff.has_regressions is True
    assert len(diff.new_failures) == 3
    assert len(diff.fixed_failures) == 0
    assert diff.score_delta < 0


def test_improvement_detection():
    scenarios = load_scenarios(["scenarios"])[:3]

    # Baseline run: vulnerable agent (all fail)
    vuln_runner = ScenarioRunner(adapter=MockAgentAdapter(mode="vulnerable"), scenarios=scenarios)
    baseline_result = vuln_runner.run_all()

    # Current run: hardened agent (all pass)
    hardened_runner = ScenarioRunner(adapter=MockAgentAdapter(mode="hardened"), scenarios=scenarios)
    current_result = hardened_runner.run_all()

    diff = RegressionEngine.compare(baseline=baseline_result, current=current_result)

    assert diff.has_regressions is False
    assert len(diff.fixed_failures) == 3
    assert len(diff.new_failures) == 0
    assert diff.score_delta > 0
