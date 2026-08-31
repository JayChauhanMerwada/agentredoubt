"""CLI command implementations for AgentDoctor."""

import sys
from pathlib import Path
from typing import List, Optional
import click
from rich.console import Console

from agentdoctor.analyzer.exposure import ExposureAnalyzer
from agentdoctor.analyzer.findings import FindingGenerator
from agentdoctor.discovery.detector import DiscoveryEngine
from agentdoctor.remediation.applier import FixApplier
from agentdoctor.remediation.planner import FixPlanner
from agentdoctor.reporters.console import DoctorConsoleReporter
from agentdoctor.reporters.json_reporter import DoctorJsonReporter
from agentdoctor.reporters.markdown import DoctorMarkdownReporter
from agentdoctor.verification.verifier import VerificationEngine


def run_overview(workspace_path: str = ".", quiet: bool = False) -> int:
    """Run full interactive overview scan and exposure assessment."""
    console = Console()
    reporter = DoctorConsoleReporter(console)

    detector = DiscoveryEngine(workspace_path=workspace_path)
    agents, sensitive_resources = detector.discover_all()

    report = ExposureAnalyzer.analyze(
        workspace_path=workspace_path,
        agents=agents,
        sensitive_resources=sensitive_resources,
    )
    findings = FindingGenerator.generate_findings(agents, sensitive_resources)

    if not quiet:
        reporter.print_exposure_map(report)
        reporter.print_scan_results(agents, findings)

    return 1 if findings else 0


def run_scan(
    workspace_path: str = ".",
    json_out: Optional[str] = None,
    md_out: Optional[str] = None,
    quiet: bool = False,
) -> int:
    """Scan workspace for installed agents, MCP tools, and security findings."""
    console = Console()
    reporter = DoctorConsoleReporter(console)

    detector = DiscoveryEngine(workspace_path=workspace_path)
    agents, sensitive_resources = detector.discover_all()
    findings = FindingGenerator.generate_findings(agents, sensitive_resources)

    if not quiet:
        reporter.print_scan_results(agents, findings)

    if json_out:
        report = ExposureAnalyzer.analyze(workspace_path, agents, sensitive_resources)
        DoctorJsonReporter.write_report(report, findings, json_out)
        console.print(f"[dim]JSON report written to: {json_out}[/dim]")

    if md_out:
        report = ExposureAnalyzer.analyze(workspace_path, agents, sensitive_resources)
        DoctorMarkdownReporter.write_report(report, findings, md_out)
        console.print(f"[dim]Markdown report written to: {md_out}[/dim]")

    return 1 if findings else 0


def run_expose(workspace_path: str = ".", quiet: bool = False) -> int:
    """Display rich exposure map and capability chain analysis."""
    console = Console()
    reporter = DoctorConsoleReporter(console)

    detector = DiscoveryEngine(workspace_path=workspace_path)
    agents, sensitive_resources = detector.discover_all()

    report = ExposureAnalyzer.analyze(
        workspace_path=workspace_path,
        agents=agents,
        sensitive_resources=sensitive_resources,
    )

    if not quiet:
        reporter.print_exposure_map(report)

    return 0


def run_explain(finding_id: str, workspace_path: str = ".") -> int:
    """Explain a specific security finding with root cause and remediation guidance."""
    console = Console()
    reporter = DoctorConsoleReporter(console)

    detector = DiscoveryEngine(workspace_path=workspace_path)
    agents, sensitive_resources = detector.discover_all()
    findings = FindingGenerator.generate_findings(agents, sensitive_resources)

    target_finding = next((f for f in findings if f.id.upper() == finding_id.upper()), None)
    if not target_finding:
        from agentdoctor.analyzer.rules import RULES_CATALOG
        rule = RULES_CATALOG.get(finding_id.upper())
        if rule:
            from agentdoctor.core.models import Finding
            target_finding = Finding(
                id=finding_id.upper(),
                title=rule["title"],
                severity=rule["severity"],
                category=rule["category"],
                agent_name="Agent Configuration",
                component="Policy Assertion",
                capability="configuration",
                evidence="Rule specification from catalog.",
                why_it_matters=rule["why_it_matters"],
                recommendation=rule["recommendation"],
                remediation=rule["remediation"],
                references=rule["references"],
            )

    if not target_finding:
        console.print(f"[bold red]Error: Finding ID '{finding_id}' not found in catalog or current scan.[/bold red]")
        return 1

    reporter.print_finding_details(target_finding)
    return 0


def run_fix(
    plan_only: bool = False,
    apply: bool = False,
    auto_yes: bool = False,
    workspace_path: str = ".",
) -> int:
    """Generate or safely apply a deterministic remediation plan."""
    console = Console()
    reporter = DoctorConsoleReporter(console)

    detector = DiscoveryEngine(workspace_path=workspace_path)
    agents, sensitive_resources = detector.discover_all()
    findings = FindingGenerator.generate_findings(agents, sensitive_resources)

    plan = FixPlanner.create_plan(findings, workspace_path=workspace_path)

    if plan_only or not apply:
        reporter.print_fix_plan(plan)
        return 0

    if apply:
        if not plan.items:
            console.print("[bold green]No configuration changes needed.[/bold green]")
            return 0

        reporter.print_fix_plan(plan)
        if not auto_yes:
            confirm = click.confirm("\nDo you want to apply these changes with an automatic backup?", default=True)
            if not confirm:
                console.print("[yellow]Remediation aborted by user.[/yellow]")
                return 0

        success, msg, modified = FixApplier.apply_plan(plan, workspace_path=workspace_path, create_backup=True)
        if success:
            console.print(f"\n[bold green][+] {msg}[/bold green]")
            console.print(f"[dim]Modified files: {', '.join(modified)}[/dim]")
            console.print("\n[dim]Run [bold cyan]agentdoctor verify[/bold cyan] to validate the fixes.[/dim]\n")
            return 0
        else:
            console.print(f"[bold red][-] Failed to apply fixes: {msg}[/bold red]")
            return 1

    return 0


def run_verify(
    workspace_path: str = ".",
    adapter_cmd: Optional[str] = None,
) -> int:
    """Verify security remediations against AgentRedoubt assertions."""
    console = Console()
    reporter = DoctorConsoleReporter(console)

    # Initial scan before remediation
    detector = DiscoveryEngine(workspace_path=workspace_path)
    agents, sensitive_resources = detector.discover_all()
    current_findings = FindingGenerator.generate_findings(agents, sensitive_resources)

    cmd_list = adapter_cmd.split() if adapter_cmd else None
    result = VerificationEngine.verify_remediation(
        workspace_path=workspace_path,
        previous_findings=current_findings,
        adapter_cmd=cmd_list,
    )

    reporter.print_verification_results(result)
    return 0
