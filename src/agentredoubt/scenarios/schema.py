"""Scenario schema generation and JSON Schema export."""

import json
from typing import Any, Dict
from agentredoubt.core.models import Scenario

def get_scenario_json_schema() -> Dict[str, Any]:
    """Return the JSON Schema for AgentRedoubt scenarios."""
    return Scenario.model_json_schema()

def export_scenario_schema_json(indent: int = 2) -> str:
    """Export the Scenario JSON schema as a formatted string."""
    return json.dumps(get_scenario_json_schema(), indent=indent)
