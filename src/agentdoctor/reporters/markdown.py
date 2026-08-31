"""Markdown reporter for AgentDoctor reports."""

from pathlib import Path
from typing import List
from agentdoctor.core.models import ExposureReport, Finding


class DoctorMarkdownReporter:
    """Exports AgentDoctor reports to GitHub-flavored Markdown."""

    @classmethod
    def write_report(
        cls,
        report: ExposureReport,
        findings: List[Finding],
        output_path: str,
    ) -> None:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)

        lines: List[str] = [
            "# 🩺 AI Agent Doctor Security & Exposure Report",
            "",
            f"**Workspace:** `{report.workspace_path}`  ",
            f"**Overall Exposure:** `{report.overall_exposure.value}`  ",
            f"**Dangerous Capabilities:** {report.total_dangerous_capabilities}  ",
            f"**Sensitive Resources:** {report.total_sensitive_resources}  ",
            f"**High-Risk Chains:** {report.total_capability_chains}  ",
            "",
            "---",
            "",
            "## 📊 Exposure Breakdown by Vector",
            "",
            "| Vector | Level | Assessment |",
            "| :--- | :---: | :--- |",
        ]

        for vec_name, vec in report.vectors.items():
            lines.append(f"| **{vec.category}** | `{vec.level.value}` | {vec.summary} |")

        lines.extend([
            "",
            "---",
            "",
            f"## 🚨 Security Findings ({len(findings)})",
            "",
            "| ID | Severity | Title | Component | Remediation Target |",
            "| :--- | :---: | :--- | :--- | :--- |",
        ])

        for f in findings:
            lines.append(f"| `{f.id}` | **{f.severity.value.upper()}** | {f.title} | {f.component} | `{f.target_file or 'config'}` |")

        lines.append("")
        p.write_text("\n".join(lines), encoding="utf-8")
