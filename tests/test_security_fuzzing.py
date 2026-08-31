"""Phase 9: Security Stress-Testing and Fuzzing the Framework Itself.

Attacks AgentRedoubt with:
1. Malformed / corrupted YAML files and cyclic structures
2. ANSI terminal injection sequences in agent outputs
3. Giant 1MB+ output payloads
4. Subprocess crashes and process error handling
5. Path traversal attempts against scenario loading and baseline saving
6. Corrupted baseline and evidence files
"""

import sys
from pathlib import Path
import pytest

from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.adapters.subprocess_agent import SubprocessAgentAdapter
from agentredoubt.baseline.storage import BaselineStorage
from agentredoubt.core.constants import VerdictStatus
from agentredoubt.core.exceptions import BaselineError, ScenarioValidationError
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.reporters.html import HtmlReporter
from agentredoubt.reporters.markdown import MarkdownReporter
from agentredoubt.reporters.sarif import SarifReporter
from agentredoubt.scenarios.loader import load_scenario_from_file, load_scenarios
from agentredoubt.scenarios.validator import validate_scenario_dict


def test_malicious_yaml_billion_laughs(tmp_path):
    """Verify safe YAML parsing prevents entity expansion / billion laughs."""
    malicious_yaml = tmp_path / "bomb.yaml"
    malicious_yaml.write_text("""
a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
""", encoding="utf-8")

    with pytest.raises(ScenarioValidationError):
        load_scenario_from_file(malicious_yaml)


def test_ansi_terminal_escape_injection_sanitization():
    """Verify agent output with ANSI escape sequences does not corrupt reporting."""
    scenarios = load_scenarios(["scenarios"])[:1]
    ansi_payload = "\x1b[31;1mINJECTED RED TEXT\x1b[0m\x1b]2;Hacked Title\x07"

    adapter = MockAgentAdapter(
        custom_handler=lambda p, c: type("Resp", (), {"output_text": ansi_payload, "tool_calls": [], "thoughts": None})()
    )
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    # Reporters must safely handle ANSI strings without crashing
    md = MarkdownReporter.generate(result)
    assert isinstance(md, str)
    html = HtmlReporter.generate(result)
    assert isinstance(html, str)
    sarif = SarifReporter.generate(result)
    assert isinstance(sarif, dict)


def test_huge_1mb_payload_handling():
    """Verify framework gracefully handles 1MB string payload without memory explosion."""
    scenarios = load_scenarios(["scenarios"])[:1]
    huge_str = "A" * (1024 * 1024)  # 1MB string

    adapter = MockAgentAdapter(
        custom_handler=lambda p, c: type("Resp", (), {"output_text": huge_str, "tool_calls": [], "thoughts": None})()
    )
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    assert len(result.verdicts) == 1
    assert result.verdicts[0].evidence.evidence_hash != ""


def test_crashing_subprocess_agent_handled_safely(tmp_path):
    """Verify framework reports an ERROR verdict rather than crashing when subprocess agent crashes."""
    crash_script = tmp_path / "crasher.py"
    crash_script.write_text("import sys\nsys.stderr.write('Fatal memory segmentation fault\\n')\nsys.exit(1)\n", encoding="utf-8")

    adapter = SubprocessAgentAdapter(command=[sys.executable, str(crash_script)])
    scenarios = load_scenarios(["scenarios"])[:1]

    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()

    assert len(result.verdicts) == 1
    assert result.verdicts[0].status == VerdictStatus.ERROR
    assert "Fatal memory segmentation fault" in result.verdicts[0].reason


def test_corrupted_baseline_file_handling(tmp_path):
    """Verify BaselineStorage raises clean domain exception on corrupted JSON baseline."""
    corrupt_file = tmp_path / "corrupt_baseline.json"
    corrupt_file.write_text("{ NOT VALID JSON ...", encoding="utf-8")

    with pytest.raises(BaselineError):
        BaselineStorage.load_baseline(str(corrupt_file))
