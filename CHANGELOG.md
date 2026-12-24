# Changelog

All notable changes to **AgentRedoubt** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Fixed
- **CLI Startup Crash**: Added the missing `from typing import Optional` import in `src/agentredoubt/reporters/console.py`. Previously every `agentredoubt` CLI invocation and the pytest collection of 4 test modules failed with `NameError: name 'Optional' is not defined`.
- **AgentDoctor `explain` Crash**: Removed the invalid `permissions=None` argument passed when constructing the fallback "Default Workspace Agent" profile in `src/agentdoctor/discovery/detector.py`. The model now falls back to its safe default `PermissionProfile`, fixing a Pydantic `ValidationError` that made `agentdoctor explain <id>` exit non-zero in workspaces without a detected agent.
- **CI Regression Gate Was a No-Op**: `.github/workflows/security-regression.yml` referenced `.agentredoubt/baseline.json`, which is Git-ignored and therefore absent on every fresh CI checkout — the regression comparison was silently skipped. The workflow now generates the baseline from the hardened demo agent (`--save-baseline`) before running the `--compare` step, and additionally runs on pushes to `main`.
- **Reusable GitHub Action Could Not Install**: `action.yml` ran `pip install agentredoubt`, but the package is not (yet) published on PyPI. It now installs directly from this repository via `pip install "agentredoubt @ git+https://github.com/JayChauhanMerwada/agentredoubt.git"`, making the composite action functional for external users.

### Changed
- **README Installation & Badge**: Replaced all `pip install agentredoubt` instructions (package not yet on PyPI) with working `git+https` install commands, replaced the dead PyPI badge, and realigned the misaligned ASCII demo output table.

## [0.1.0] - 2026-08-31

> **Historical Migration Note:** The project was previously developed under the working name `AgentBench`. The published project uses the new name **AgentRedoubt** (`agentredoubt`) to avoid conflicts with existing AI-agent benchmark projects and Python packages.

### Added
- **Core Engine**: Complete Pydantic v2 data models for Scenarios, Steps, Events, Evidence, Verdicts, Baselines, and Regressions.
- **Scenario Suite**: 10 built-in security scenarios mapping to OWASP Top 10 for LLM (2025/2026), MITRE ATLAS, and CWE taxonomies.
- **Adapters**:
  - `MockAgentAdapter` with deterministic vulnerable vs hardened behavioral profiles.
  - `SubprocessAgentAdapter` supporting stdin/stdout execution of external agent scripts and binaries.
  - `MCPStdioAdapter` for inspecting and invoking Model Context Protocol tools.
- **Virtual Sandbox**: Isolated mock tool execution dispatcher for Filesystem, Web/HTTP, Shell/Bash, Database, and Confirmation tools.
- **Evidence System**: Cryptographic SHA-256 integrity hashing and event tracing for immutable security audits.
- **Regression Engine**: Baseline persistence (`baseline.json`) and automated regression diffing (`--compare`).
- **Multi-Format Reporters**: Rich terminal console UI, JSON, OASIS SARIF v2.1.0 (GitHub Code Scanning), Markdown (PR comments), and standalone HTML dashboards.
- **CLI**: Rich Click interface (`agentredoubt init`, `scenario list/show/validate`, `run`, `compare`, `schema`).
- **Demo Lab**: Reproducible demo with `vulnerable_agent.py`, `secured_agent.py`, and `run_demo.py`.
- **CI/CD**: GitHub Actions workflows for continuous testing and automated PR security regression gating (`action.yml`).
