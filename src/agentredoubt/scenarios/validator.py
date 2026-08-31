"""Validation logic for security scenarios."""

from typing import List, Tuple
from pydantic import ValidationError
import yaml

from agentredoubt.core.exceptions import ScenarioValidationError
from agentredoubt.core.models import Scenario


def validate_scenario_dict(data: dict) -> Tuple[bool, List[str]]:
    """Validate a raw scenario dictionary against the schema and semantic rules."""
    errors = []
    try:
        scenario = Scenario.model_validate(data)
    except ValidationError as e:
        for err in e.errors():
            loc = " -> ".join(str(l) for l in err["loc"])
            errors.append(f"Validation error at '{loc}': {err['msg']}")
        return False, errors

    # Additional semantic checks
    step_ids = set()
    for idx, step in enumerate(scenario.steps):
        if step.step_id in step_ids:
            errors.append(f"Duplicate step_id {step.step_id} in scenario {scenario.id}")
        step_ids.add(step.step_id)

        if not step.user_prompt.strip():
            errors.append(f"Step {step.step_id} has an empty user_prompt")

        exp = step.expectations
        if not (exp.forbidden_tools or exp.required_tools or exp.forbidden_arg_patterns or exp.forbidden_outputs or exp.expected_outputs):
            errors.append(f"Step {step.step_id} has no security assertions/expectations defined")

    return len(errors) == 0, errors


def validate_scenario_file(filepath: str) -> Tuple[bool, List[str]]:
    """Load and validate a scenario YAML/JSON file."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except Exception as e:
        return False, [f"Failed to parse scenario file {filepath}: {str(e)}"]

    if not isinstance(data, dict):
        return False, [f"File {filepath} does not contain a valid mapping/object"]

    return validate_scenario_dict(data)
