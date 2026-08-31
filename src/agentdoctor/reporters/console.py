"""Rich console renderer for AgentDoctor exposure maps, findings, and fix plans."""

from typing import List, Optional
from rich.box import ROUNDED, SIMPLE
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from agentdoctor.core.constants import ExposureLevel
from agentdoctor.core.models import (
    AgentClient,
    ExposureReport,
    Finding,
    FixPlan,
    VerificationResult,
)
from agentredoubt.core.constants import Severity


class DoctorConsoleReporter:
    """Renders clean, cross-platform terminal displays for AgentDoctor."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def print_banner(self) -> None:
        self.console.print("\n[bold cyan][DOCTOR] AI AGENT DOCTOR[/bold cyan] [dim]v0.1.0 - Security Exposure & Configuration Doctor[/dim]\n")

    def print_exposure_map(self, report: ExposureReport) -> None:
        self.print_banner()

        for agent in report.agents:
            self.console.print(f"[bold white]{agent.name}[/bold white] [dim]({agent.version or 'unversioned'})[/dim]")
            self.console.print("-" * 40)

            table = Table(box=SIMPLE, show_header=True, header_style="bold magenta")
            table.add_column("Vector", style="bold", width=18)
            table.add_column("Exposure", width=12)
            table.add_column("Assessment & Reachable Scope")

            for cat_name, vec in report.vectors.items():
                if vec.level == ExposureLevel.CRITICAL:
                    level_badge = "[bold red]CRITICAL[/bold red]"
                elif vec.level == ExposureLevel.HIGH:
                    level_badge = "[bold yellow]HIGH[/bold yellow]"
                elif vec.level == ExposureLevel.MEDIUM:
                    level_badge = "[bold cyan]MEDIUM[/bold cyan]"
                elif vec.level == ExposureLevel.LOW:
                    level_badge = "[bold green]LOW[/bold green]"
                else:
                    level_badge = "[dim green]SAFE[/dim green]"

                table.add_row(vec.category, level_badge, vec.summary)

            self.console.print(table)
            self.console.print()

        # Print Summary Stats
        stats_panel = Panel(
            f"[bold red]{report.total_dangerous_capabilities}[/bold red] dangerous capabilities detected   |   "
            f"[bold yellow]{report.total_sensitive_resources}[/bold yellow] sensitive resources reachable   |   "
            f"[bold magenta]{report.total_capability_chains}[/bold magenta] high-risk capability chains",
            title="[bold]Summary Assessment[/bold]",
            border_style="red" if report.overall_exposure in (ExposureLevel.CRITICAL, ExposureLevel.HIGH) else "green",
            box=ROUNDED,
        )
        self.console.print(stats_panel)

        # Print High-Risk Capability Chains
        all_chains = [c for v in report.vectors.values() for c in v.capability_chains]
        if all_chains:
            self.console.print("\n[bold red][!] High-Risk Capability Chains Detected:[/bold red]")
            for chain in all_chains:
                self.console.print(f"  [bold red]* {chain.title}[/bold red]")
                self.console.print(f"    [dim]Steps: {' -> '.join(chain.capabilities)}[/dim]")
                self.console.print(f"    [dim italic]{chain.description}[/dim italic]\n")

    def print_scan_results(self, agents: List[AgentClient], findings: List[Finding]) -> None:
        self.print_banner()

        # Agents Summary Table
        agent_table = Table(box=ROUNDED, title="[bold]Installed AI Agents & Configs[/bold]", header_style="bold cyan")
        agent_table.add_column("Agent Client", width=24)
        agent_table.add_column("Status", width=12)
        agent_table.add_column("MCP Servers", width=12)
        agent_table.add_column("Configs Detected")

        for a in agents:
            cfgs = ", ".join(a.config_files) if a.config_files else "[dim]default[/dim]"
            agent_table.add_row(a.name, f"[green]{a.status.value}[/green]", str(len(a.mcp_servers)), cfgs)

        self.console.print(agent_table)
        self.console.print()

        # Findings Table
        if not findings:
            self.console.print("[bold green][+] No security misconfigurations or exposed credentials found![/bold green]\n")
            return

        find_table = Table(box=ROUNDED, title=f"[bold]Security Findings ({len(findings)} Total)[/bold]", header_style="bold magenta")
        find_table.add_column("ID", style="bold", width=8)
        find_table.add_column("Severity", width=10)
        find_table.add_column("Title", width=36)
        find_table.add_column("Component", width=18)
        find_table.add_column("Remediation Target")

        for f in findings:
            sev_str = f"[bold red]CRITICAL[/bold red]" if f.severity == Severity.CRITICAL else f"[bold yellow]HIGH[/bold yellow]" if f.severity == Severity.HIGH else f"[cyan]{f.severity.value}[/cyan]"
            find_table.add_row(f.id, sev_str, f.title, f.component, f.target_file or "[dim]agent config[/dim]")

        self.console.print(find_table)
        self.console.print("\n[dim]Run [bold cyan]agentdoctor explain <ID>[/bold cyan] for details, or [bold cyan]agentdoctor fix --plan[/bold cyan] to generate remediation diffs.[/dim]\n")

    def print_finding_details(self, f: Finding) -> None:
        self.console.print(f"\n[bold cyan]FINDING DETAILS: {f.id}[/bold cyan] [bold red]({f.severity.value.upper()})[/bold red]")
        self.console.print(f"[bold]{f.title}[/bold]\n")

        self.console.print(f"[bold yellow]WHAT:[/bold yellow]\n  {f.evidence}\n")
        self.console.print(f"[bold yellow]WHY IT MATTERS:[/bold yellow]\n  {f.why_it_matters}\n")
        self.console.print(f"[bold yellow]RECOMMENDATION:[/bold yellow]\n  {f.recommendation}\n")
        self.console.print(f"[bold yellow]REMEDIATION TARGET:[/bold yellow]\n  {f.target_file or 'Agent Configuration'}\n")

        if f.references:
            self.console.print("[bold yellow]REFERENCES:[/bold yellow]")
            for ref in f.references:
                self.console.print(f"  * {ref}")
            self.console.print()

    def print_fix_plan(self, plan: FixPlan) -> None:
        self.console.print(f"\n[bold cyan][FIX PLAN] PROPOSED REMEDIATION PLAN ({len(plan.items)} fixes)[/bold cyan]")
        self.console.print("[dim]Review the unified diff below. No changes have been applied to your files.[/dim]\n")

        if not plan.items:
            self.console.print("[bold green]All findings are within acceptable limits or require manual architectural review.[/bold green]\n")
            return

        for idx, item in enumerate(plan.items, 1):
            self.console.print(f"[bold white]{idx}. Fix {item.finding_id}: {item.file_path}[/bold white]")
            self.console.print(f"[dim]{item.description}[/dim]\n")
            syntax = Syntax(item.unified_diff, "diff", theme="monokai", line_numbers=False)
            self.console.print(syntax)
            self.console.print()

        self.console.print("[dim]To safely apply this plan with an automatic backup, run:[/dim]")
        self.console.print("[bold green]agentdoctor fix --apply[/bold green]\n")

    def print_verification_results(self, res: VerificationResult) -> None:
        self.console.print("\n[bold cyan][VERIFY] SECURITY REMEDIATION VERIFICATION[/bold cyan]\n")

        table = Table(box=ROUNDED, show_header=True, header_style="bold cyan")
        table.add_column("State", style="bold", width=14)
        table.add_column("Critical", width=12)
        table.add_column("High", width=12)
        table.add_column("Medium", width=12)
        table.add_column("Low", width=12)

        table.add_row(
            "BEFORE",
            f"[red]{res.before_critical}[/red]",
            f"[yellow]{res.before_high}[/yellow]",
            f"[cyan]{res.before_medium}[/cyan]",
            f"[green]{res.before_low}[/green]",
        )
        table.add_row(
            "AFTER",
            f"[green]{res.after_critical}[/green]",
            f"[yellow]{res.after_high}[/yellow]",
            f"[cyan]{res.after_medium}[/cyan]",
            f"[green]{res.after_low}[/green]",
        )

        self.console.print(table)
        self.console.print()

        self.console.print(f"[bold green]FIXED:[/bold green] {len(res.fixed_findings)} findings ({', '.join(res.fixed_findings) if res.fixed_findings else 'none'})")
        self.console.print(f"[bold yellow]REMAINING:[/bold yellow] {len(res.remaining_findings)} findings ({', '.join(res.remaining_findings) if res.remaining_findings else 'none'})")
        self.console.print(f"[bold magenta]REGRESSIONS:[/bold magenta] {len(res.regressions_detected)} new findings\n")

        if res.verified_with_engine:
            self.console.print("[bold green][+] AgentRedoubt Security Engine: Runtime assertions confirmed agent adheres to hardened boundaries.[/bold green]\n")
