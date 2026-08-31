"""JSON reporter for AgentDoctor findings and exposure reports."""

import json
from pathlib import Path
from typing import Any, Dict, List
from agentdoctor.core.models import ExposureReport, Finding


class DoctorJsonReporter:
    """Exports AgentDoctor reports to formatted JSON."""

    @classmethod
    def write_report(
        cls,
        report: ExposureReport,
        findings: List[Finding],
        output_path: str,
    ) -> None:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)

        payload: Dict[str, Any] = {
            "exposure_report": report.model_dump(),
            "findings": [f.model_dump() for f in findings],
        }

        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
