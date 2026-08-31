"""Unit tests for JSON, SARIF, Markdown, and HTML report generators."""

import json
from pathlib import Path
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.reporters.html import HtmlReporter
from agentredoubt.reporters.json_reporter import JsonReporter
from agentredoubt.reporters.markdown import MarkdownReporter
from agentredoubt.reporters.sarif import SarifReporter
from agentredoubt.scenarios.loader import load_scenarios


def test_reporters_output_generation(tmp_path):
    scenarios = load_scenarios(["scenarios"])[:2]
    runner = ScenarioRunner(adapter=MockAgentAdapter(mode="vulnerable"), scenarios=scenarios)
    result = runner.run_all()

    # 1. JSON
    json_file = tmp_path / "report.json"
    JsonReporter.write_file(result, json_file)
    assert json_file.exists()
    with open(json_file, "r") as f:
        data = json.load(f)
        assert data["run_id"] == result.run_id

    # 2. SARIF
    sarif_file = tmp_path / "report.sarif"
    SarifReporter.write_file(result, sarif_file)
    assert sarif_file.exists()
    with open(sarif_file, "r") as f:
        sarif_data = json.load(f)
        assert sarif_data["version"] == "2.1.0"
        assert len(sarif_data["runs"]) > 0

    # 3. Markdown
    md_file = tmp_path / "report.md"
    MarkdownReporter.write_file(result, md_file)
    assert md_file.exists()
    content = md_file.read_text(encoding="utf-8")
    assert "AgentRedoubt Security Assessment Report" in content

    # 4. HTML
    html_file = tmp_path / "report.html"
    HtmlReporter.write_file(result, html_file)
    assert html_file.exists()
    html_content = html_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_content
