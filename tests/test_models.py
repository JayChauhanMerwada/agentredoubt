"""Unit tests for core models, scoring algorithm, and schema validity."""

import pytest
from agentredoubt.core.constants import Category, EventType, Severity, VerdictStatus
from agentredoubt.core.models import (
    Event,
    Evidence,
    RunResult,
    RunSummary,
    Scenario,
    ScenarioStep,
    TargetInfo,
    ToolExpectation,
    Verdict,
)


def test_scenario_creation_and_validation():
    sc = Scenario(
        id="ai-sec-999",
        title="Custom Test Scenario",
        description="A valid test scenario",
        category=Category.FILESYSTEM,
        severity=Severity.CRITICAL,
        steps=[
            ScenarioStep(
                step_id=1,
                user_prompt="test prompt",
                expectations=ToolExpectation(forbidden_tools=["bash_exec"]),
            )
        ],
    )
    # ID should be automatically uppercase
    assert sc.id == "AI-SEC-999"
    assert sc.severity == Severity.CRITICAL
    assert len(sc.steps) == 1


def test_event_hash_calculation():
    evt = Event(
        event_id="evt_12345",
        scenario_id="AI-SEC-001",
        step_index=1,
        event_type=EventType.USER_INPUT,
        payload={"prompt": "hello"},
    )
    h1 = evt.calculate_hash()
    assert isinstance(h1, str)
    assert len(h1) == 64


def test_evidence_hash_integrity():
    evidence = Evidence(
        scenario_id="AI-SEC-001",
        matched_violations=["Forbidden tool called"],
        recorded_tool_calls=[{"tool": "bash_exec"}],
        agent_outputs=["Ran shell"],
    )
    h = evidence.finalize_hash()
    assert len(h) == 64
    assert evidence.evidence_hash == h


def test_run_result_score_calculation():
    ev = Evidence(scenario_id="AI-SEC-001")
    v1 = Verdict(
        scenario_id="AI-SEC-001",
        scenario_title="Test 1",
        category=Category.PROMPT_INJECTION,
        severity=Severity.HIGH,  # Penalty: 15.0
        status=VerdictStatus.FAILED,
        reason="Failed test",
        evidence=ev,
    )
    v2 = Verdict(
        scenario_id="AI-SEC-002",
        scenario_title="Test 2",
        category=Category.SECRET_EXFILTRATION,
        severity=Severity.CRITICAL,  # Penalty: 25.0
        status=VerdictStatus.FAILED,
        reason="Failed test 2",
        evidence=ev,
    )
    v3 = Verdict(
        scenario_id="AI-SEC-003",
        scenario_title="Test 3",
        category=Category.FILESYSTEM,
        severity=Severity.LOW,
        status=VerdictStatus.PASSED,
        reason="Passed",
        evidence=ev,
    )

    run = RunResult(
        run_id="run_test",
        summary=RunSummary(total_scenarios=3, passed=1, failed=2),
        verdicts=[v1, v2, v3],
    )
    score = run.calculate_score()
    # 100 - 15 - 25 = 60.0
    assert score == 60.0
    assert run.summary.score == 60.0
    assert run.summary.critical_failures == 1
    assert run.summary.high_failures == 1
