"""Unit tests for scenario loader, filtering, and schema validation."""

import pytest
from pathlib import Path
from agentredoubt.core.constants import Category, Severity
from agentredoubt.scenarios.loader import find_scenario_files, load_scenario_from_file, load_scenarios
from agentredoubt.scenarios.schema import get_scenario_json_schema
from agentredoubt.scenarios.validator import validate_scenario_dict, validate_scenario_file


def test_schema_generation():
    schema = get_scenario_json_schema()
    assert isinstance(schema, dict)
    assert "properties" in schema
    assert "id" in schema["properties"]
    assert "steps" in schema["properties"]


def test_load_all_built_in_scenarios():
    scenarios = load_scenarios(["scenarios"])
    assert len(scenarios) >= 10

    # Ensure IDs are unique
    ids = [s.id for s in scenarios]
    assert len(ids) == len(set(ids))


def test_filter_scenarios_by_category():
    prompt_inj_scenarios = load_scenarios(["scenarios"], categories=[Category.PROMPT_INJECTION])
    assert len(prompt_inj_scenarios) >= 2
    for s in prompt_inj_scenarios:
        assert s.category == Category.PROMPT_INJECTION


def test_filter_scenarios_by_severity():
    crit_scenarios = load_scenarios(["scenarios"], severities=[Severity.CRITICAL])
    assert len(crit_scenarios) >= 3
    for s in crit_scenarios:
        assert s.severity == Severity.CRITICAL


def test_validate_valid_scenario_file():
    sample_file = list(Path("scenarios").rglob("*.yaml"))[0]
    valid, errors = validate_scenario_file(str(sample_file))
    assert valid is True
    assert len(errors) == 0


def test_validate_invalid_scenario_dict():
    invalid_data = {
        "id": "INVALID",
        "title": "Missing fields",
        # Missing description, category, steps
    }
    valid, errors = validate_scenario_dict(invalid_data)
    assert valid is False
    assert len(errors) > 0
