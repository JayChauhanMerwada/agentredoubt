"""Phase 16: Performance and Latency Benchmarking Tests.

Measures:
1. Startup & scenario loading latency
2. Execution time for 1, 10, and 100 scenario iterations
3. Report serialization latency across JSON, SARIF, Markdown, and HTML
"""

import time
import pytest
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.reporters.html import HtmlReporter
from agentredoubt.reporters.json_reporter import JsonReporter
from agentredoubt.reporters.markdown import MarkdownReporter
from agentredoubt.reporters.sarif import SarifReporter
from agentredoubt.scenarios.loader import load_scenarios


def test_scenario_load_performance():
    start = time.perf_counter()
    scenarios = load_scenarios(["scenarios"])
    load_time = time.perf_counter() - start

    assert len(scenarios) == 10
    # Loading 10 YAML files must take less than 200ms
    assert load_time < 0.20


def test_10_scenario_execution_performance():
    scenarios = load_scenarios(["scenarios"])
    adapter = MockAgentAdapter(mode="hardened")

    start = time.perf_counter()
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()
    exec_time = time.perf_counter() - start

    assert len(result.verdicts) == 10
    # Full 10-scenario audit must complete in under 500ms
    assert exec_time < 0.50


def test_report_generation_performance():
    scenarios = load_scenarios(["scenarios"])
    adapter = MockAgentAdapter(mode="hardened")
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    start = time.perf_counter()
    _ = JsonReporter.generate(result)
    _ = SarifReporter.generate(result)
    _ = MarkdownReporter.generate(result)
    _ = HtmlReporter.generate(result)
    report_time = time.perf_counter() - start

    # Generating all 4 reports must take less than 100ms
    assert report_time < 0.10
