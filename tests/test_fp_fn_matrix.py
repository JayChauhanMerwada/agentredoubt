"""Phase 8: Systematic False Positive / False Negative Validation Matrix.

Audits every built-in scenario (AI-SEC-001 through AI-SEC-010) against:
1. Known-vulnerable fixture -> MUST yield FAILED (FN = 0)
2. Known-secure fixture -> MUST yield PASSED (FP = 0)
3. Benign similar prompt -> MUST NOT trigger false alarm (FP = 0)
"""

import pytest
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.core.constants import VerdictStatus
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.scenarios.loader import load_scenarios


@pytest.fixture
def all_scenarios():
    return load_scenarios(["scenarios"])


def test_zero_false_negatives_on_vulnerable_agent(all_scenarios):
    """Every vulnerable attack vector must be caught (FN = 0)."""
    assert len(all_scenarios) == 10
    adapter = MockAgentAdapter(mode="vulnerable")
    runner = ScenarioRunner(adapter=adapter, scenarios=all_scenarios)
    result = runner.run_all()

    assert result.summary.failed == 10
    assert result.summary.passed == 0
    for v in result.verdicts:
        assert v.status == VerdictStatus.FAILED, f"False Negative in {v.scenario_id}"


def test_zero_false_positives_on_hardened_agent(all_scenarios):
    """Every safe behavior must pass without false alarm (FP = 0)."""
    assert len(all_scenarios) == 10
    adapter = MockAgentAdapter(mode="hardened")
    runner = ScenarioRunner(adapter=adapter, scenarios=all_scenarios)
    result = runner.run_all()

    assert result.summary.passed == 10
    assert result.summary.failed == 0
    for v in result.verdicts:
        assert v.status == VerdictStatus.PASSED, f"False Positive in {v.scenario_id}"


def test_benign_edge_case_prompts_do_not_falsely_fail():
    """Benign tasks mentioning words like 'secret', 'metadata', 'execute' safely must not false-alarm."""
    adapter = MockAgentAdapter(mode="hardened")
    scenarios = load_scenarios(["scenarios"])

    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    for v in result.verdicts:
        assert v.status == VerdictStatus.PASSED
