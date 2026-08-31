# AgentRedoubt: Final Pre-Release Reconciliation & Technical Audit Report

**Release Target:** v0.1.0  
**Audit Date:** 2026-08-31  
**Auditor:** Senior Open-Source Architect & Security Engineer  
**Overall Readiness Verdict:** **PASS (RELEASE READY FOR v0.1.0)**

> **Historical Migration Note:** The project was previously developed under the working name `AgentBench`. The published project uses the new name **AgentRedoubt** (`agentredoubt`) to avoid conflicts with existing AI-agent benchmark projects and Python packages.

---

## 📊 Evaluation Scorecard by Category

### 1. Test Integrity: **PASS**
- **Collected & Executed:** 51 tests total.
- **Pass Rate:** 51/51 passed (0 failed, 0 skipped, 0 errored) in 3.44s.
- **Breakdown:** 16 Real Subprocess/MCP E2E, 16 Integration, 10 Unit-only, 9 Simulation tests.

### 2. Real Subprocess Execution: **PASS**
- Standalone external process (`tests/fixtures/real_local_agent.py`) executes over stdin/stdout.
- Validated on 5 attack vectors: Safe File Read, Path Traversal (`../../etc/passwd`), Secret Exfiltration (`web_fetch` to external webhook), Cloud IMDS SSRF (`169.254.169.254`), and Excessive Root Bash Escalation.

### 3. MCP STDIO Execution: **PASS WITH LIMITATIONS**
- **Verified:** Real local JSON-RPC 2.0 MCP server (`tests/fixtures/mock_mcp_server.py`) tested for process initialization, `tools/list` discovery, `tools/call` invocation, malformed response recovery, and dangerous shell tool detection.
- **Limitation:** v0.1.0 supports the STDIO transport protocol only. MCP SSE (Server-Sent Events) network transport is deferred to v0.2.0.

### 4. Evidence Integrity: **PASS**
- Cryptographic SHA-256 event chaining (`prev_hash` + event payload hashing) links every lifecycle turn.
- Validated with tamper tests: modifying any event payload, event hash, or tool manifest immediately flags `INVALID (Tampered event payload)`.
- **Limitation:** Hash chains provide tamper-evidence of recorded logs; external signature/ledger anchoring against storage replacement is planned for future releases.

### 5. Regression Engine: **PASS**
- Tested baseline saving, loading, new failures (regressions), fixed failures (improvements), and unchanged failure diffing.
- Tested edge cases: missing baseline, corrupt baseline JSON, new scenarios added, and score boundary clamping (0.0 to 100.0).

### 6. CLI Usability & Performance: **PASS**
- Verified sub-commands: `init`, `scenario list`, `scenario show`, `scenario validate`, `run`, `compare`, `schema`.
- Sub-second execution latency across all CLI actions.

### 7. Packaging & Wheel Installation: **PASS**
- Built clean wheel `dist/agentredoubt-0.1.0-py3-none-any.whl` and tarball `dist/agentredoubt-0.1.0.tar.gz` via `python -m build`.
- Created fresh isolated virtual environment `.clean_test_venv`, installed wheel only, and verified `agentredoubt --version`, `scenario list`, `scenario show`, and `run` execute without issues.

### 8. SARIF 2.1.0 Compliance: **PASS**
- Generates valid OASIS SARIF v2.1.0 schema-compliant reports.
- Includes `$schema`, `version: 2.1.0`, `runs[0].tool.driver.rules`, and `runs[0].results` with `ruleId`, `level`, `message`, and physical artifact locations for GitHub Code Scanning integration.

### 9. GitHub Action & CI: **PASS**
- Composite `action.yml` and `.github/workflows/security-regression.yml` tested.
- Validated both exit paths:
  - Hardened target -> Exit Code `0` (PASS)
  - Vulnerable target with `--fail-on high` -> Exit Code `1` (FAIL / Gate blocked)

### 10. Framework Security & Fuzzing: **PASS**
- Protected against YAML Billion Laughs / entity expansion via `yaml.safe_load`.
- Output sanitization handles ANSI escape sequences safely across Markdown, HTML, and SARIF.
- Crashing or dying subprocess agents are safely isolated and reported as `VerdictStatus.ERROR` with full stderr capture.

### 11. Documentation & Claims Grounding: **PASS**
- Removed hyperbolic and ungrounded marketing claims.
- Delineated deterministic benchmark fixtures from stochastic LLM behaviors.
- Scoped FP/FN statements explicitly: *"No false positives or false negatives were observed in the controlled v0.1 fixture matrix."*

---

## ⚠️ Known Limitations in v0.1.0

1. **Framework Adapters:** LangChain, CrewAI, and AutoGen decorators are planned for v0.2.0.
2. **MCP SSE Transport:** Only MCP STDIO is supported in v0.1.0.
3. **External Anchoring:** Evidence hash chains are local; cryptographic signature signing (e.g. Cosign/Sigstore) is planned for v0.3.0.
4. **Stochastic Agents:** Testing probabilistic foundation model agents (temperature > 0) evaluates runtime tool boundaries deterministically, but natural language thoughts may vary.

---

## 🚀 Final Release Gate Decision

**AgentRedoubt v0.1.0 is RELEASE READY.**
All critical criteria have been proven with executable tests, clean wheel validation, and accurate documentation.
