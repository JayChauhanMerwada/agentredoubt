"""Click CLI interface for AgentDoctor."""

import sys
from typing import Optional
import click

from agentdoctor import __version__
from agentdoctor.cli.commands import (
    run_explain,
    run_expose,
    run_fix,
    run_overview,
    run_scan,
    run_verify,
)


@click.group(invoke_without_command=True, context_settings=dict(help_option_names=["-h", "--help"]))
@click.version_option(version=__version__, prog_name="agentdoctor")
@click.option("-p", "--path", "workspace_path", default=".", help="Workspace path to inspect")
@click.option("-q", "--quiet", is_flag=True, help="Suppress terminal output")
@click.pass_context
def cli(ctx: click.Context, workspace_path: str, quiet: bool):
    """AI Agent Doctor: See what your AI coding agents can access & fix dangerous settings."""
    if ctx.invoked_subcommand is None:
        exit_code = run_overview(workspace_path=workspace_path, quiet=quiet)
        if exit_code != 0:
            sys.exit(exit_code)


@cli.command("scan")
@click.option("-p", "--path", "workspace_path", default=".", help="Workspace path to scan")
@click.option("--json", "json_out", help="Write JSON report to file")
@click.option("--markdown", "md_out", help="Write Markdown report to file")
@click.option("-q", "--quiet", is_flag=True, help="Suppress terminal output")
def cmd_scan(workspace_path: str, json_out: Optional[str], md_out: Optional[str], quiet: bool):
    """Discover installed AI agents, MCP tools, and security findings."""
    exit_code = run_scan(workspace_path=workspace_path, json_out=json_out, md_out=md_out, quiet=quiet)
    if exit_code != 0:
        sys.exit(exit_code)


@cli.command("expose")
@click.option("-p", "--path", "workspace_path", default=".", help="Workspace path to inspect")
@click.option("-q", "--quiet", is_flag=True, help="Suppress terminal output")
def cmd_expose(workspace_path: str, quiet: bool):
    """Display visual exposure map, reachable sensitive assets, and capability chains."""
    exit_code = run_expose(workspace_path=workspace_path, quiet=quiet)
    if exit_code != 0:
        sys.exit(exit_code)


@cli.command("explain")
@click.argument("finding_id")
@click.option("-p", "--path", "workspace_path", default=".", help="Workspace path")
def cmd_explain(finding_id: str, workspace_path: str):
    """Explain a specific security finding (e.g. agentdoctor explain AD-001)."""
    exit_code = run_explain(finding_id=finding_id, workspace_path=workspace_path)
    if exit_code != 0:
        sys.exit(exit_code)


@cli.command("fix")
@click.option("--plan", "plan_only", is_flag=True, default=True, help="Generate and review proposed diff without applying changes")
@click.option("--apply", "apply", is_flag=True, help="Safely apply remediation plan with automatic backup")
@click.option("-y", "--yes", "auto_yes", is_flag=True, help="Skip confirmation prompt on apply")
@click.option("-p", "--path", "workspace_path", default=".", help="Workspace path")
def cmd_fix(plan_only: bool, apply: bool, auto_yes: bool, workspace_path: str):
    """Generate reviewable fix diffs or safely apply remediation with backups."""
    exit_code = run_fix(plan_only=plan_only, apply=apply, auto_yes=auto_yes, workspace_path=workspace_path)
    if exit_code != 0:
        sys.exit(exit_code)


@cli.command("verify")
@click.option("-p", "--path", "workspace_path", default=".", help="Workspace path to verify")
@click.option("-a", "--adapter", "adapter_cmd", help="External agent command to test against")
def cmd_verify(workspace_path: str, adapter_cmd: Optional[str]):
    """Verify remediations by reconciling findings and running AgentRedoubt assertions."""
    exit_code = run_verify(workspace_path=workspace_path, adapter_cmd=adapter_cmd)
    if exit_code != 0:
        sys.exit(exit_code)


if __name__ == "__main__":
    cli()
