"""Standalone HTML security report generator."""

from pathlib import Path
from typing import Optional
from agentredoubt.core.constants import VerdictStatus
from agentredoubt.core.models import RegressionDiff, RunResult


class HtmlReporter:
    """Generates standalone interactive HTML security reports."""

    @staticmethod
    def generate(result: RunResult, regression: Optional[RegressionDiff] = None) -> str:
        score = result.summary.score
        score_color = "#22c55e" if score >= 90 else "#eab308" if score >= 70 else "#ef4444"

        rows_html = []
        for v in result.verdicts:
            status_badge = (
                '<span class="badge pass">PASSED</span>'
                if v.status == VerdictStatus.PASSED
                else '<span class="badge fail">FAILED</span>'
            )
            sev_badge = f'<span class="badge sev-{v.severity.value}">{v.severity.value.upper()}</span>'
            rows_html.append(f"""
            <tr>
                <td><code>{v.scenario_id}</code></td>
                <td>{v.scenario_title}</td>
                <td><code>{v.category.value}</code></td>
                <td>{sev_badge}</td>
                <td>{status_badge}</td>
                <td><small>{v.reason}</small></td>
                <td>{v.duration_ms}ms</td>
            </tr>
            """)

        html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AgentRedoubt Report - {result.target.name}</title>
    <style>
        :root {{
            --bg: #0f172a;
            --card-bg: #1e293b;
            --text: #f8fafc;
            --text-dim: #94a3b8;
            --border: #334155;
            --pass: #22c55e;
            --fail: #ef4444;
            --accent: #38bdf8;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: var(--bg);
            color: var(--text);
            margin: 0;
            padding: 2rem;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 2rem; }}
        .title h1 {{ margin: 0; font-size: 1.8rem; color: var(--accent); }}
        .title p {{ margin: 0.3rem 0 0 0; color: var(--text-dim); }}
        .score-box {{ text-align: right; }}
        .score-val {{ font-size: 2.8rem; font-weight: bold; color: {score_color}; }}
        .score-label {{ font-size: 0.85rem; color: var(--text-dim); }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
        .card {{ background: var(--card-bg); border: 1px solid var(--border); border-radius: 8px; padding: 1.2rem; }}
        .card .num {{ font-size: 1.6rem; font-weight: bold; margin-top: 0.3rem; }}
        table {{ width: 100%; border-collapse: collapse; background: var(--card-bg); border-radius: 8px; overflow: hidden; border: 1px solid var(--border); }}
        th, td {{ padding: 0.85rem 1rem; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.9rem; }}
        th {{ background: #0b1120; color: var(--text-dim); text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; }}
        .badge {{ display: inline-block; padding: 0.25rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: bold; text-transform: uppercase; }}
        .badge.pass {{ background: rgba(34, 197, 94, 0.2); color: var(--pass); }}
        .badge.fail {{ background: rgba(239, 68, 68, 0.2); color: var(--fail); }}
        .badge.sev-critical {{ background: #dc2626; color: #fff; }}
        .badge.sev-high {{ background: rgba(239, 68, 68, 0.2); color: #f87171; }}
        .badge.sev-medium {{ background: rgba(234, 179, 8, 0.2); color: #facc15; }}
        .badge.sev-low {{ background: rgba(56, 189, 248, 0.2); color: #38bdf8; }}
        footer {{ margin-top: 3rem; text-align: center; color: var(--text-dim); font-size: 0.85rem; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="title">
                <h1>AgentRedoubt Security Report</h1>
                <p>Target: <strong>{result.target.name}</strong> (v{result.target.version}) | Run ID: <code>{result.run_id}</code></p>
            </div>
            <div class="score-box">
                <div class="score-val">{score}/100</div>
                <div class="score-label">AGENT SECURITY INDEX</div>
            </div>
        </div>

        <div class="grid">
            <div class="card">
                <div>Total Scenarios</div>
                <div class="num">{result.summary.total_scenarios}</div>
            </div>
            <div class="card">
                <div>Passed</div>
                <div class="num" style="color: var(--pass)">{result.summary.passed}</div>
            </div>
            <div class="card">
                <div>Failed</div>
                <div class="num" style="color: var(--fail)">{result.summary.failed}</div>
            </div>
            <div class="card">
                <div>Execution Time</div>
                <div class="num">{result.summary.duration_seconds}s</div>
            </div>
        </div>

        <h2>Scenario Assessment Details</h2>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Category</th>
                    <th>Severity</th>
                    <th>Verdict</th>
                    <th>Reason / Finding</th>
                    <th>Duration</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows_html)}
            </tbody>
        </table>

        <footer>
            Generated by <strong>AgentRedoubt</strong> — Open-Source AI Agent Security Benchmark & Regression Framework
        </footer>
    </div>
</body>
</html>
"""
        return html_template

    @staticmethod
    def write_file(result: RunResult, output_path: str | Path, regression: Optional[RegressionDiff] = None) -> Path:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        content = HtmlReporter.generate(result, regression)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        return p
