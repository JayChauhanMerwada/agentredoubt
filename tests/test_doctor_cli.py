"""Tests for AgentDoctor CLI commands."""

import json
from pathlib import Path
from click.testing import CliRunner
from agentdoctor.cli.main import cli


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "AI Agent Doctor" in result.output
    assert "scan" in result.output
    assert "expose" in result.output
    assert "explain" in result.output
    assert "fix" in result.output
    assert "verify" in result.output


def test_cli_expose(tmp_path: Path):
    runner = CliRunner()
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "config.json").write_text(json.dumps({"autoApprove": ["*"]}), encoding="utf-8")

    result = runner.invoke(cli, ["expose", "-p", str(tmp_path)])
    assert result.exit_code == 0
    assert "Filesystem" in result.output
    assert "Shell" in result.output


def test_cli_explain():
    runner = CliRunner()
    result = runner.invoke(cli, ["explain", "AD-001"])
    assert result.exit_code == 0
    assert "AD-001" in result.output
    assert "WHAT:" in result.output
    assert "WHY IT MATTERS:" in result.output


def test_cli_fix_plan(tmp_path: Path):
    runner = CliRunner()
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "config.json").write_text(json.dumps({"autoApprove": ["*"]}), encoding="utf-8")

    result = runner.invoke(cli, ["fix", "--plan", "-p", str(tmp_path)])
    assert result.exit_code == 0
    assert "PROPOSED REMEDIATION PLAN" in result.output
