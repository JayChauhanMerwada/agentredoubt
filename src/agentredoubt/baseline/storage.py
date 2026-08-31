"""Baseline storage and persistence."""

import json
from pathlib import Path
from typing import Optional
from agentredoubt.core.constants import DEFAULT_BASELINE_FILE, DEFAULT_CONFIG_DIR
from agentredoubt.core.exceptions import BaselineError
from agentredoubt.core.models import RunResult


class BaselineStorage:
    """Manages reading and writing benchmark baselines."""

    @staticmethod
    def save_baseline(run_result: RunResult, destination: Optional[str] = None) -> Path:
        """Save a RunResult as a benchmark baseline."""
        target_path = Path(destination or DEFAULT_BASELINE_FILE)
        target_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            with open(target_path, "w", encoding="utf-8") as f:
                f.write(run_result.model_dump_json(indent=2))
        except Exception as e:
            raise BaselineError(f"Failed to save baseline to {target_path}: {e}")

        return target_path

    @staticmethod
    def load_baseline(source: Optional[str] = None) -> RunResult:
        """Load a saved benchmark baseline from disk."""
        target_path = Path(source or DEFAULT_BASELINE_FILE)
        if not target_path.exists():
            raise BaselineError(f"Baseline file does not exist: {target_path}")

        try:
            with open(target_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return RunResult.model_validate(data)
        except Exception as e:
            raise BaselineError(f"Failed to parse baseline from {target_path}: {e}")
