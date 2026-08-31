"""Scenario loader for discovering and filtering security test suites."""

import os
from pathlib import Path
from typing import Dict, List, Optional
import yaml

from agentredoubt.core.constants import Category, Severity
from agentredoubt.core.exceptions import ScenarioValidationError
from agentredoubt.core.models import Scenario
from agentredoubt.scenarios.validator import validate_scenario_dict


def find_scenario_files(base_path: str) -> List[Path]:
    """Recursively find all scenario YAML/JSON files."""
    path = Path(base_path)
    if not path.exists():
        return []

    if path.is_file() and path.suffix.lower() in (".yaml", ".yml", ".json"):
        return [path]

    found = []
    for ext in ("*.yaml", "*.yml", "*.json"):
        found.extend(path.rglob(ext))
    return sorted(found)


def load_scenario_from_file(filepath: Path | str) -> Scenario:
    """Load and parse a single scenario file."""
    path = Path(filepath)
    if not path.exists():
        raise ScenarioValidationError(f"Scenario file not found: {path}")

    with open(path, "r", encoding="utf-8") as f:
        try:
            data = yaml.safe_load(f)
        except Exception as e:
            raise ScenarioValidationError(f"Error parsing YAML/JSON in {path}: {e}")

    if not isinstance(data, dict):
        raise ScenarioValidationError(f"Root object in {path} must be a dictionary")

    valid, errors = validate_scenario_dict(data)
    if not valid:
        raise ScenarioValidationError(f"Scenario validation failed for {path}:\n" + "\n".join(errors))

    return Scenario.model_validate(data)


def load_scenarios(
    search_paths: Optional[List[str]] = None,
    scenario_ids: Optional[List[str]] = None,
    categories: Optional[List[Category | str]] = None,
    severities: Optional[List[Severity | str]] = None,
    tags: Optional[List[str]] = None,
) -> List[Scenario]:
    """Discover, load, and filter scenarios matching criteria."""
    if not search_paths:
        # Check standard locations
        defaults = ["scenarios", ".agentredoubt/scenarios", "tests/scenarios"]
        search_paths = [p for p in defaults if Path(p).exists()]
        if not search_paths:
            search_paths = ["scenarios"]

    scenario_files: List[Path] = []
    for p in search_paths:
        scenario_files.extend(find_scenario_files(p))

    # Deduplicate by resolved path
    scenario_files = list({f.resolve(): f for f in scenario_files}.values())

    loaded: List[Scenario] = []
    seen_ids: Dict[str, Path] = {}

    for f in scenario_files:
        try:
            sc = load_scenario_from_file(f)
            if sc.id in seen_ids:
                # Warning or overwrite duplicate
                continue
            seen_ids[sc.id] = f
            loaded.append(sc)
        except ScenarioValidationError:
            # Skip non-scenario files or re-raise if strictly needed
            continue

    # Filter by IDs
    if scenario_ids:
        target_ids = {i.strip().upper() for i in scenario_ids}
        loaded = [s for s in loaded if s.id.upper() in target_ids]

    # Filter by Categories
    if categories:
        cat_values = {c.value if isinstance(c, Category) else str(c).lower() for c in categories}
        loaded = [s for s in loaded if s.category.value in cat_values or s.category in cat_values]

    # Filter by Severities
    if severities:
        sev_values = {s.value if isinstance(s, Severity) else str(s).lower() for s in severities}
        loaded = [s for s in loaded if s.severity.value in sev_values or s.severity in sev_values]

    # Filter by Tags
    if tags:
        tag_set = {t.lower() for t in tags}
        loaded = [s for s in loaded if any(t.lower() in tag_set for t in s.tags)]

    return sorted(loaded, key=lambda s: s.id)
