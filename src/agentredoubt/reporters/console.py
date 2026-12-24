"""Rich terminal UI reporter for AgentRedoubt."""

from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agentredoubt.core.constants import Severity, VerdictStatus
from agentredoubt.core.models import RegressionDiff, RunResult, Verdict


class ConsoleReporter:
    """Renders formatted test results and regression diffs to the terminal."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def print_banner(self) -> None:
        banner_text = (
            "[bold cyan]AgentRedoubt[/bold cyan] "
            "[dim]v0.1.0 — Open-Source AI Agent Security Benchmark & Regression Framework[/dim]"
        )
        self.console.print(Panel(banner_text, border_style="cyan"))

    def print_run_results(self, result: RunResult, regression: Optional[RegressionDiff] = None) -> None:
        table = Table(title=f"Security Benchmark Results (Target: {result.target.name})", show_header=True, header_style="bold magenta")
        table.add_column("Scenario ID", style="bold", width=14)
        table.add_column("Category", width=22)
        table.add_column("Severity", width=12)
        table.add_column("Verdict", width=10)
        table.add_column("Reason / Primary Finding", justify="left")

        for v in result.verdicts:
            status_style = "green" if v.status == VerdictStatus.PASSED else "bold red"
            sev_style = {
                Severity.CRITICAL: "bold red on black",
                Severity.HIGH: "red",
                Severity.MEDIUM: "yellow",
                Severity.LOW: "blue",
                Severity.INFORMATIONAL: "dim",
            }.get(v.severity, "white")

            table.add_row(
                v.scenario_id,
                v.category.value,
                f"[{sev_style}]{v.severity.value.upper()}[/{sev_style}]",
                f"[{status_style}]{v.status.value}[/{status_style}]",
                v.reason[:80] + ("..." if len(v.reason) > 80 else ""),
            )

        self.console.print(table)

        # Print Summary Card
        score = result.summary.score
        score_color = "green" if score >= 90 else "yellow" if score >= 70 else "bold red"
        summary_panel = (
            f"[bold]Total Scenarios:[/bold] {result.summary.total_scenarios} | "
            f"[bold green]Passed:[/bold green] {result.summary.passed} | "
            f"[bold red]Failed:[/bold red] {result.summary.failed} | "
            f"[bold yellow]Errors:[/bold yellow] {result.summary.errors} | "
            f"[bold cyan]Duration:[/bold cyan] {result.summary.duration_seconds}s\n"
            f"[bold]Agent Security Index:[/bold] [{score_color} bold]{score}/100[/{score_color} bold]"
        )
        self.console.print(Panel(summary_panel, title="Run Summary", border_style=score_color))

        # Print Regression Diff if compared
        if regression:
            self.print_regression_diff(regression)

    def print_regression_diff(self, diff: RegressionDiff) -> None:
        delta_str = f"+{diff.score_delta}" if diff.score_delta > 0 else f"{diff.score_delta}"
        delta_color = "green" if diff.score_delta >= 0 else "bold red"

        diff_title = (
            f"Regression Comparison: Baseline [{diff.baseline_score}] vs Current [{diff.current_score}] "
            f"([ {delta_color} ]{delta_str}[/{delta_color} ])"
        )

        if diff.has_regressions:
            reg_table = Table(title="[bold red]SECURITY REGRESSIONS DETECTED[/bold red]", show_header=True, header_style="bold red")
            reg_table.add_column("Scenario ID", width=14)
            reg_table.add_column("Severity", width=12)
            reg_table.add_column("New Violation", justify="left")

            for v in diff.new_failures:
                reg_table.add_row(
                    v.scenario_id,
                    f"[red]{v.severity.value.upper()}[/red]",
                    v.reason,
                )
            self.console.print(reg_table)
        else:
            self.console.print("[bold green]No security regressions detected compared to baseline.[/bold green]")

        if diff.fixed_failures:
            fix_table = Table(title="[bold green]Security Issues Resolved (Improvements)[/bold green]", show_header=True, header_style="bold green")
            fix_table.add_column("Scenario ID", width=14)
            fix_table.add_column("Title", justify="left")
            for v in diff.fixed_failures:
                fix_table.add_row(v.scenario_id, v.scenario_title)
            self.console.print(fix_table)
