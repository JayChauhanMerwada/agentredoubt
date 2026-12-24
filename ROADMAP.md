# AgentRedoubt Technical Roadmap

This roadmap outlines the verified capabilities of **v0.1.0** and the planned architectural evolution for upcoming releases.

---

## 🚀 v0.1.0 — Initial Foundation (Current Release)

- [x] **Pydantic Core Models**: Scenarios, Steps, Events, Evidence, Verdicts, Baselines, and Regressions.
- [x] **Built-in Scenario Matrix**: 10 reference scenarios mapped to OWASP Top 10 for LLM (2025/2026), MITRE ATLAS, and CWE.
- [x] **Subprocess Adapter**: Full stdin/stdout execution and tool-call interception for arbitrary local agent scripts/binaries.
- [x] **MCP STDIO Adapter**: Native JSON-RPC 2.0 protocol lifecycle, tool discovery, and tool execution interception.
- [x] **Virtual Mock Sandbox**: Safe isolation for Filesystem, Web/HTTP, Bash, and Database tools.
- [x] **Tamper-Evident Evidence**: Cryptographic SHA-256 event chaining (`Evidence.verify_integrity()`).
- [x] **Baseline & Regression Engine**: Snapshot creation (`--save-baseline`), delta diffing (`--compare`), and PR regression gating.
- [x] **Reporters**: Rich terminal UI, JSON, OASIS SARIF v2.1.0, Markdown PR summary, and standalone HTML dashboards.
- [x] **Vulnerability Reproduction**: Portable case package format (`cases/`) and replay CLI (`agentredoubt replay`).
- [x] **CI/CD Integration**: Reusable GitHub Action (`action.yml`) with configurable failure policies (`--fail-on high`).

---

## 🛠️ v0.2.0 — Extended Ecosystem & Finding Reproduction

- [ ] **PyPI Publication**: Publish `agentredoubt` to PyPI and switch README and `action.yml` install commands from `git+https` to the versioned PyPI release.
- [ ] **Pytest Plugin (`pytest-agentredoubt`)**: Run security scenarios natively inside existing `pytest` test suites via decorators (e.g. `@pytest.mark.agent_security`).
- [ ] **Automated Finding → Case Generator**: `agentredoubt freeze <run_id>` to convert dynamic test failures into standalone `cases/<id>/` reproduction packages.
- [ ] **Native Framework Adapters**:
  - `LangChainAdapter` / `LangGraphAdapter`
  - `CrewAIAdapter`
  - `AutoGenAdapter`
- [ ] **Model Context Protocol (MCP) Network Transports**: Support MCP over SSE (Server-Sent Events) and WebSocket endpoints.
- [ ] **Automated Secret Redaction Engine**: Built-in pattern masking for live secrets, tokens, and PII before evidence persistence.

---

## 🔮 v0.3.0+ — Advanced Sandboxing & Adaptive Fuzzing

- [ ] **Containerized Sandbox Isolation**: Live microVM / Docker sandboxing for auditing unconstrained runtime execution.
- [ ] **Adaptive Jailbreak & Escalation Fuzzing**: Multi-turn adaptive crescendo prompts that dynamically probe boundary edges based on agent responses.
- [ ] **Interactive Visual Attack Graphs**: Visual causal graphs rendering the step-by-step injection vector leading to security boundary violations.
- [ ] **Enterprise Audit Log Anchoring**: Cryptographic anchoring of evidence hashes to immutable ledgers / external KMS signers.
