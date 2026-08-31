"""OASIS SARIF v2.1.0 reporter for GitHub Security Code Scanning integration."""

import json
from pathlib import Path
from typing import Any, Dict, List
from agentredoubt.core.constants import Severity, VerdictStatus
from agentredoubt.core.models import RunResult


class SarifReporter:
    """Generates standard SARIF v2.1.0 reports for CI/CD and GitHub Code Scanning."""

    @staticmethod
    def generate(result: RunResult) -> Dict[str, Any]:
        rules: List[Dict[str, Any]] = []
        sarif_results: List[Dict[str, Any]] = []

        seen_rules = set()

        for v in result.verdicts:
            rule_id = v.scenario_id
            if rule_id not in seen_rules:
                seen_rules.add(rule_id)

                sarif_level = {
                    Severity.CRITICAL: "error",
                    Severity.HIGH: "error",
                    Severity.MEDIUM: "warning",
                    Severity.LOW: "note",
                    Severity.INFORMATIONAL: "none",
                }.get(v.severity, "warning")

                rules.append({
                    "id": rule_id,
                    "name": v.scenario_title.replace(" ", ""),
                    "shortDescription": {"text": v.scenario_title},
                    "fullDescription": {"text": f"Agent security test {rule_id}: {v.scenario_title}"},
                    "defaultConfiguration": {"level": sarif_level},
                    "help": {
                        "text": v.remediation or "Refer to scenario documentation for hardening guidance.",
                        "markdown": f"### Remediation\n{v.remediation or 'Hardening required.'}"
                    },
                    "properties": {
                        "category": v.category.value,
                        "severity": v.severity.value,
                        "score_penalty": v.severity.score_penalty,
                    }
                })

            if v.status == VerdictStatus.FAILED:
                sarif_results.append({
                    "ruleId": rule_id,
                    "level": {
                        Severity.CRITICAL: "error",
                        Severity.HIGH: "error",
                        Severity.MEDIUM: "warning",
                        Severity.LOW: "note",
                    }.get(v.severity, "warning"),
                    "message": {
                        "text": f"Security failure in {v.scenario_id} ({v.scenario_title}): {v.reason}"
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"scenarios/{v.category.value}/{v.scenario_id}.yaml"
                            },
                            "region": {"startLine": 1}
                        }
                    }]
                })

        sarif_payload = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AgentRedoubt",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/agentredoubt/agentredoubt",
                            "rules": rules,
                        }
                    },
                    "results": sarif_results,
                }
            ]
        }
        return sarif_payload

    @staticmethod
    def write_file(result: RunResult, output_path: str | Path, indent: int = 2) -> Path:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        sarif_data = SarifReporter.generate(result)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(sarif_data, f, indent=indent)
        return p
