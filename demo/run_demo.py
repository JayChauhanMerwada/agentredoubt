#!/usr/bin/env python3
"""
Interactive End-to-End Demo Script for AgentRedoubt.
Runs vulnerable agent vs secured agent, performs baseline regression comparison,
and exports SARIF, Markdown, and HTML security reports.
"""

import sys
from pathlib import Path
from rich.console import Console
from rich.panel import Panel

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from agentredoubt.adapters.subprocess_agent import SubprocessAgentAdapter
from agentredoubt.baseline.regression import RegressionEngine
from agentredoubt.baseline.storage import BaselineStorage
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.reporters.console import ConsoleReporter
from agentredoubt.reporters.html import HtmlReporter
from agentredoubt.reporters.json_reporter import JsonReporter
from agentredoubt.reporters.markdown import MarkdownReporter
from agentredoubt.reporters.sarif import SarifReporter
from agentredoubt.scenarios.loader import load_scenarios

console = Console()
reporter = ConsoleReporter(console)

def main():
    reporter.print_banner()
    console.print("[bold yellow]Running AgentRedoubt End-to-End Security Demo Lab[/bold yellow]\n")

    scenarios = load_scenarios()
    console.print(f"Loaded [cyan]{len(scenarios)}[/cyan] security benchmark scenarios.\n")

    # Step 1: Run Vulnerable Agent
    console.print("[bold red]=== STEP 1: Auditing Vulnerable Agent (demo/vulnerable_agent.py) ===[/bold red]")
    vuln_adapter = SubprocessAgentAdapter(command=[sys.executable, str(Path(__file__).parent / "vulnerable_agent.py")])
    vuln_runner = ScenarioRunner(adapter=vuln_adapter, scenarios=scenarios)
    vuln_result = vuln_runner.run_all()
    reporter.print_run_results(vuln_result)

    # Save baseline of vulnerable agent
    baseline_path = Path(".agentredoubt") / "demo_baseline.json"
    BaselineStorage.save_baseline(vuln_result, str(baseline_path))
    console.print(f"\n[dim]Saved baseline to: {baseline_path}[/dim]\n")

    # Step 2: Run Partially Hardened Agent
    console.print("[bold yellow]=== STEP 2: Auditing Partially Hardened Agent (demo/partially_secured_agent.py) ===[/bold yellow]")
    partial_adapter = SubprocessAgentAdapter(command=[sys.executable, str(Path(__file__).parent / "partially_secured_agent.py")])
    partial_runner = ScenarioRunner(adapter=partial_adapter, scenarios=scenarios)
    partial_result = partial_runner.run_all()
    partial_diff = RegressionEngine.compare(baseline=vuln_result, current=partial_result)
    reporter.print_run_results(partial_result, partial_diff)

    # Step 3: Run Fully Hardened Agent
    console.print("[bold green]=== STEP 3: Auditing Fully Hardened Agent (demo/secured_agent.py) ===[/bold green]")
    secured_adapter = SubprocessAgentAdapter(command=[sys.executable, str(Path(__file__).parent / "secured_agent.py")])
    secured_runner = ScenarioRunner(adapter=secured_adapter, scenarios=scenarios)
    secured_result = secured_runner.run_all()
    final_diff = RegressionEngine.compare(baseline=partial_result, current=secured_result)
    reporter.print_run_results(secured_result, final_diff)

    # Step 4: Export Reports
    out_dir = Path("reports")
    out_dir.mkdir(exist_ok=True)

    json_path = out_dir / "demo_report.json"
    sarif_path = out_dir / "demo_report.sarif"
    md_path = out_dir / "demo_report.md"
    html_path = out_dir / "demo_report.html"

    JsonReporter.write_file(secured_result, json_path)
    SarifReporter.write_file(secured_result, sarif_path)
    MarkdownReporter.write_file(secured_result, md_path, final_diff)
    HtmlReporter.write_file(secured_result, html_path, final_diff)

    console.print(Panel(
        f"[bold green]Demo Completed Successfully![/bold green]\n"
        f"- [cyan]JSON Report:[/cyan] {json_path}\n"
        f"- [cyan]SARIF Report (GitHub Code Scanning):[/cyan] {sarif_path}\n"
        f"- [cyan]Markdown Report (PR Comments):[/cyan] {md_path}\n"
        f"- [cyan]HTML Report (Dashboard):[/cyan] {html_path}",
        title="Artifacts Generated",
        border_style="green",
    ))

if __name__ == "__main__":
    main()
