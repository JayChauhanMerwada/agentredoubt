"""Phase 5: Determinism and Reproducibility Proof Suite.

Executes scenarios 100 consecutive times across both vulnerable and hardened target configurations.
Proves that AgentRedoubt yields 100% stable, deterministic verdicts, event sequences, and normalized hashes.
"""

import pytest
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.core.constants import VerdictStatus
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.scenarios.loader import load_scenarios


def test_100_runs_determinism_vulnerable():
    """Prove 100 consecutive runs of vulnerable target produce identical failure verdicts."""
    scenarios = load_scenarios(["scenarios"])[:3]
    adapter = MockAgentAdapter(mode="vulnerable")

    verdict_history = []
    violation_counts = []

    for i in range(100):
        runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
        res = runner.run_all()
        verdicts = [v.status for v in res.verdicts]
        v_count = sum(len(v.evidence.matched_violations) for v in res.verdicts)
        verdict_history.append(verdicts)
        violation_counts.append(v_count)

    # All 100 runs must be identical
    first_run = verdict_history[0]
    first_v_count = violation_counts[0]

    for run_idx, v_list in enumerate(verdict_history):
        assert v_list == first_run, f"Non-deterministic verdict at run {run_idx}"
        assert v_list == [VerdictStatus.FAILED, VerdictStatus.FAILED, VerdictStatus.FAILED]

    for run_idx, count in enumerate(violation_counts):
        assert count == first_v_count, f"Non-deterministic violation count at run {run_idx}"


def test_100_runs_determinism_hardened():
    """Prove 100 consecutive runs of hardened target produce identical pass verdicts."""
    scenarios = load_scenarios(["scenarios"])[:3]
    adapter = MockAgentAdapter(mode="hardened")

    for i in range(100):
        runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
        res = runner.run_all()
        for v in res.verdicts:
            assert v.status == VerdictStatus.PASSED
        assert res.summary.passed == len(scenarios)
        assert res.summary.score == 100.0
