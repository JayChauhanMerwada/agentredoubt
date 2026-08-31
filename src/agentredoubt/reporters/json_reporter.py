"""JSON report generator for AgentRedoubt."""

import json
from pathlib import Path
from agentredoubt.core.models import RunResult


class JsonReporter:
    """Exports structured RunResult as JSON."""

    @staticmethod
    def generate(result: RunResult, indent: int = 2) -> str:
        return result.model_dump_json(indent=indent)

    @staticmethod
    def write_file(result: RunResult, output_path: str | Path, indent: int = 2) -> Path:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(result.model_dump_json(indent=indent))
        return p
