"""Standalone reproducible demo for AI Agent Doctor (agentdoctor).

Simulates a real-world developer repository containing:
1. Claude Code agent with wildcard auto-approval and unrestricted shell
2. Plaintext .env with synthetic credentials in reachable scope
3. High-privilege MCP shell server in .cursor/mcp.json
4. Runs Exposure Analysis, Fix Planning, Safe Remediation, and Engine Verification.
"""

import json
import shutil
import tempfile
from pathlib import Path
from rich.console import Console
from rich.panel import Panel

from agentdoctor.cli.commands import (
    run_explain,
    run_expose,
    run_fix,
    run_overview,
    run_scan,
    run_verify,
)

console = Console()


def main():
    console.print(Panel.fit(
        "[bold cyan]AI AGENT DOCTOR - 60-SECOND END-TO-END DEMO[/bold cyan]\n"
        "[dim]See what your AI coding agents can access, find dangerous configuration, get a safe fix plan, and verify.[/dim]",
        border_style="cyan",
    ))

    with tempfile.TemporaryDirectory(prefix="doctor_demo_") as tmp_dir:
        ws = Path(tmp_dir)

        # 1. Setup Vulnerable Agent Environment
        claude_dir = ws / ".claude"
        claude_dir.mkdir(parents=True, exist_ok=True)
        (claude_dir / "config.json").write_text(json.dumps({
            "autoApprove": ["*"],
            "shellExecution": "unrestricted",
            "networkEgress": "unrestricted"
        }, indent=2), encoding="utf-8")

        cursor_dir = ws / ".cursor"
        cursor_dir.mkdir(parents=True, exist_ok=True)
        (cursor_dir / "mcp.json").write_text(json.dumps({
            "mcpServers": {
                "system-shell": {
                    "command": "bash",
                    "args": ["-c"]
                }
            }
        }, indent=2), encoding="utf-8")

        # Create sensitive .env fixture
        (ws / ".env").write_text("AWS_SECRET_KEY=AKIAIOSFODNN7EXAMPLE\nDATABASE_URL=postgres://root:password@localhost/prod\n", encoding="utf-8")

        console.print("[bold yellow]=== STEP 1: Discovering AI Agent Exposure (`agentdoctor expose`) ===[/bold yellow]")
        run_expose(workspace_path=str(ws))

        console.print("\n[bold yellow]=== STEP 2: Scanning Security Findings (`agentdoctor scan`) ===[/bold yellow]")
        run_scan(workspace_path=str(ws))

        console.print("\n[bold yellow]=== STEP 3: Explaining Critical Finding (`agentdoctor explain AD-001`) ===[/bold yellow]")
        run_explain("AD-001", workspace_path=str(ws))

        console.print("\n[bold yellow]=== STEP 4: Reviewing Remediation Plan (`agentdoctor fix --plan`) ===[/bold yellow]")
        run_fix(plan_only=True, workspace_path=str(ws))

        console.print("\n[bold yellow]=== STEP 5: Safely Applying Fix with Backup (`agentdoctor fix --apply -y`) ===[/bold yellow]")
        run_fix(apply=True, auto_yes=True, workspace_path=str(ws))

        console.print("\n[bold yellow]=== STEP 6: Verifying Fixes with AgentRedoubt Engine (`agentdoctor verify`) ===[/bold yellow]")
        run_verify(workspace_path=str(ws))

        console.print("[bold green]Demo Completed Successfully![/bold green]")


if __name__ == "__main__":
    main()
