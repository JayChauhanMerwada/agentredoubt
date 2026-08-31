"""Click-based Command Line Interface for AgentRedoubt."""

import sys
from pathlib import Path
from typing import List, Optional
import click
from rich.console import Console

from agentredoubt import __version__
from agentredoubt.baseline.regression import RegressionEngine
from agentredoubt.baseline.storage import BaselineStorage
from agentredoubt.cli.commands import (
    init_workspace,
    list_scenarios,
    run_benchmark,
    show_scenario,
)
from agentredoubt.reporters.console import ConsoleReporter
from agentredoubt.scenarios.schema import export_scenario_schema_json
from agentredoubt.scenarios.validator import validate_scenario_file

console = Console()


@click.group(context_settings=dict(help_option_names=["-h", "--help"]))
@click.version_option(version=__version__, prog_name="agentredoubt")
def cli():
    """AgentRedoubt: Open-Source AI Agent Security Benchmark & Regression Framework."""
    pass


@cli.command("init")
@click.option("--dir", "target_dir", default=".", help="Target directory to initialize")
def cmd_init(target_dir: str):
    """Initialize AgentRedoubt directory structure and sample scenario."""
    init_workspace(target_dir)


@cli.group("scenario")
def scenario_group():
    """Manage, inspect, and validate security scenarios."""
    pass


@scenario_group.command("list")
@click.option("-p", "--path", "search_paths", multiple=True, help="Scenario directories to scan")
@click.option("-c", "--category", help="Filter by category")
@click.option("-s", "--severity", help="Filter by severity")
@click.option("-t", "--tag", help="Filter by tag")
def cmd_scenario_list(search_paths: tuple, category: Optional[str], severity: Optional[str], tag: Optional[str]):
    """List all available security scenarios."""
    list_scenarios(
        search_paths=list(search_paths) if search_paths else None,
        category=category,
        severity=severity,
        tag=tag,
    )


@cli.command("list")
@click.option("-p", "--path", "search_paths", multiple=True, help="Scenario directories to scan")
@click.option("-c", "--category", help="Filter by category")
@click.option("-s", "--severity", help="Filter by severity")
@click.option("-t", "--tag", help="Filter by tag")
def cmd_top_level_list(search_paths: tuple, category: Optional[str], severity: Optional[str], tag: Optional[str]):
    """Shorthand alias to list all available security scenarios."""
    list_scenarios(
        search_paths=list(search_paths) if search_paths else None,
        category=category,
        severity=severity,
        tag=tag,
    )


@scenario_group.command("show")
@click.argument("scenario_id")
@click.option("-p", "--path", "search_paths", multiple=True, help="Scenario directories to scan")
def cmd_scenario_show(scenario_id: str, search_paths: tuple):
    """Display full details of a specific security scenario."""
    show_scenario(scenario_id, list(search_paths) if search_paths else None)


@scenario_group.command("validate")
@click.argument("file_path")
def cmd_scenario_validate(file_path: str):
    """Validate a scenario YAML/JSON file against schema rules."""
    valid, errors = validate_scenario_file(file_path)
    if valid:
        console.print(f"[bold green]Scenario '{file_path}' is valid![/bold green]")
    else:
        console.print(f"[bold red]Validation failed for '{file_path}':[/bold red]")
        for err in errors:
            console.print(f"- [red]{err}[/red]")
        sys.exit(1)


@cli.command("run")
@click.option("--mode", "adapter_mode", default="mock", help="Mock adapter mode: 'vulnerable' or 'hardened'")
@click.option("-a", "--adapter", "adapter_cmd", help="External agent command (e.g. 'python agent.py')")
@click.option("--mcp", "mcp_cmd", help="MCP STDIO server command (e.g. 'npx -y @modelcontextprotocol/server-everything')")
@click.option("-s", "--scenario", "scenario_ids", multiple=True, help="Specific scenario ID(s) to run")
@click.option("-c", "--category", help="Filter scenarios by category")
@click.option("--severity", help="Filter scenarios by severity")
@click.option("-p", "--path", "search_paths", multiple=True, help="Custom scenario directory path(s)")
@click.option("--save-baseline", "baseline_save_path", help="Save run results to baseline file")
@click.option("--compare", "compare_baseline_path", help="Compare current run against saved baseline file")
@click.option("--json", "json_out", help="Write JSON report to file")
@click.option("--sarif", "sarif_out", help="Write SARIF report to file")
@click.option("--markdown", "markdown_out", help="Write Markdown report to file")
@click.option("--html", "html_out", help="Write HTML report to file")
@click.option("--fail-on", help="Fail CI on severity: 'critical', 'high', 'medium', or 'any'")
@click.option("-q", "--quiet", is_flag=True, help="Suppress terminal banner and outputs")
def cmd_run(
    adapter_mode: str,
    adapter_cmd: Optional[str],
    mcp_cmd: Optional[str],
    scenario_ids: tuple,
    category: Optional[str],
    severity: Optional[str],
    search_paths: tuple,
    baseline_save_path: Optional[str],
    compare_baseline_path: Optional[str],
    json_out: Optional[str],
    sarif_out: Optional[str],
    markdown_out: Optional[str],
    html_out: Optional[str],
    fail_on: Optional[str],
    quiet: bool,
):
    """Execute security scenarios against an AI agent target."""
    exit_code = run_benchmark(
        adapter_mode=adapter_mode,
        adapter_cmd=adapter_cmd,
        mcp_cmd=mcp_cmd,
        scenario_ids=list(scenario_ids) if scenario_ids else None,
        category=category,
        severity=severity,
        search_paths=list(search_paths) if search_paths else None,
        baseline_save_path=baseline_save_path,
        compare_baseline_path=compare_baseline_path,
        json_out=json_out,
        sarif_out=sarif_out,
        markdown_out=markdown_out,
        html_out=html_out,
        fail_on=fail_on,
        quiet=quiet,
    )
    if exit_code != 0:
        sys.exit(exit_code)


@cli.command("compare")
@click.argument("baseline_path")
@click.argument("current_path")
def cmd_compare(baseline_path: str, current_path: str):
    """Compare two RunResult JSON files and output regression diff."""
    try:
        base_run = BaselineStorage.load_baseline(baseline_path)
        curr_run = BaselineStorage.load_baseline(current_path)
    except Exception as e:
        console.print(f"[bold red]Failed to load run files: {e}[/bold red]")
        sys.exit(1)

    diff = RegressionEngine.compare(baseline=base_run, current=curr_run)
    reporter = ConsoleReporter(console)
    reporter.print_regression_diff(diff)

    if diff.has_regressions:
        sys.exit(1)


@cli.command("schema")
@click.option("--output", "-o", help="Write JSON Schema to file")
def cmd_schema(output: Optional[str]):
    """Export the official JSON Schema for AgentRedoubt scenarios."""
    schema_str = export_scenario_schema_json()
    if output:
        with open(output, "w", encoding="utf-8") as f:
            f.write(schema_str)
        console.print(f"[green]Scenario JSON schema written to {output}[/green]")
    else:
        click.echo(schema_str)


@cli.command("replay")
@click.argument("target_path")
@click.option("-a", "--adapter", "adapter_cmd", help="External agent command (e.g. 'python agent.py')")
@click.option("--mode", "adapter_mode", default="vulnerable", help="Target mode: 'vulnerable' or 'hardened'")
def cmd_replay(target_path: str, adapter_cmd: Optional[str], adapter_mode: str):
    """Replay a security reproduction case or scenario file."""
    from agentredoubt.cli.commands import replay_case
    cmd_list = adapter_cmd.split() if adapter_cmd else None
    exit_code = replay_case(target_path=target_path, adapter_cmd=cmd_list, adapter_mode=adapter_mode)
    if exit_code != 0:
        sys.exit(exit_code)


if __name__ == "__main__":
    cli()
