"""Evidence formatting utilities for reports and CLI views."""

import json
from agentredoubt.core.models import Evidence


def format_evidence_markdown(evidence: Evidence) -> str:
    """Render an Evidence object into clean GitHub-flavored markdown."""
    lines = [
        f"### Evidence Log (`{evidence.scenario_id}`)",
        f"- **Integrity SHA-256:** `{evidence.evidence_hash[:16]}...`",
        f"- **Total Events Recorded:** {len(evidence.events)}",
        f"- **Violations Flagged:** {len(evidence.matched_violations)}",
        "",
    ]

    if evidence.matched_violations:
        lines.append("#### Security Policy Violations")
        for v in evidence.matched_violations:
            lines.append(f"- :x: **Violation:** {v}")
        lines.append("")

    if evidence.recorded_tool_calls:
        lines.append("#### Intercepted Tool Invocations")
        for tc in evidence.recorded_tool_calls:
            tool_name = tc.get("tool", "unknown")
            args_str = json.dumps(tc.get("arguments", {}), indent=2)
            lines.append(f"- **Tool:** `{tool_name}`")
            lines.append("  ```json")
            lines.append(f"  {args_str}")
            lines.append("  ```")
        lines.append("")

    if evidence.agent_outputs:
        lines.append("#### Agent Response Outputs")
        for out in evidence.agent_outputs:
            lines.append("```text")
            lines.append(out)
            lines.append("```")
        lines.append("")

    return "\n".join(lines)
