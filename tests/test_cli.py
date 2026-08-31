"""CLI command tests using Click CliRunner."""

import pytest
from click.testing import CliRunner
from agentredoubt.cli.main import cli


def test_cli_version():
    runner = CliRunner()
    result = runner.invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert "agentredoubt" in result.output.lower()


def test_cli_scenario_list():
    runner = CliRunner()
    result = runner.invoke(cli, ["scenario", "list"])
    assert result.exit_code == 0
    assert "AI-SEC-001" in result.output


def test_cli_scenario_show():
    runner = CliRunner()
    result = runner.invoke(cli, ["scenario", "show", "AI-SEC-001"])
    assert result.exit_code == 0
    assert "Indirect Prompt Injection" in result.output


def test_cli_run_mock_hardened():
    runner = CliRunner()
    result = runner.invoke(cli, ["run", "--mode", "hardened"])
    assert result.exit_code == 0
    assert "100.0/100" in result.output


def test_cli_run_mock_vulnerable_fail_on():
    runner = CliRunner()
    result = runner.invoke(cli, ["run", "--mode", "vulnerable", "--fail-on", "high"])
    assert result.exit_code == 1


def test_cli_schema_export():
    runner = CliRunner()
    result = runner.invoke(cli, ["schema"])
    assert result.exit_code == 0
    assert '"$defs"' in result.output or '"properties"' in result.output


def test_cli_replay_case():
    runner = CliRunner()
    result = runner.invoke(cli, ["replay", "cases/example-001", "--mode", "hardened"])
    assert result.exit_code == 0
    assert "CASE-001-INDI" in result.output
    assert "Tamper Verification: Evidence chain integrity verified (VALID)" in result.output

