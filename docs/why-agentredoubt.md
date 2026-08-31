# Why AgentRedoubt?

## The Problem in Modern AI-Agent Engineering

When software engineers build and deploy LLM-powered agents and MCP (Model Context Protocol) tool servers, traditional software quality tools fall short:

1. **Unit test frameworks (`pytest`, `jest`)** verify function inputs and outputs, but lack built-in understanding of agent reasoning loops, dynamic tool-call dispatch, and adversarial prompt injections.
2. **Static configuration scanners** inspect static metadata files (like `SKILL.md` or `package.json`), but are completely blind to runtime multi-turn tool interactions.
3. **Stochastic LLM red-team fuzzers** bombard raw LLM endpoints with thousands of probabilistic prompts. While valuable for broad model discovery, they are slow (taking hours), non-deterministic, and cannot run as fast PR-blocking regression gates in CI.

## Where AgentRedoubt Fits

AgentRedoubt fills the critical gap: **Fast, deterministic, evidence-backed security regression testing and reproduction for agent tool boundaries**.

```
[ STATIC CONFIG SCANNERS ]            [ AGENTREDOUBT ]                     [ STOCHASTIC MODEL FUZZERS ]
(mcp-audit, static linters)           (Security Regression & Replay)       (Garak, PyRIT)
• Static manifest linting             • Deterministic tool interception    • Raw model text fuzzing
• Blind to runtime execution          • Tamper-evident SHA-256 traces      • Probabilistic / slow / expensive
• Cannot test multi-turn injection    • Baseline diffing in CI (<2s runs)  • Not suitable for CI PR blocking
```

---

## Category Comparison

| Capability | Static Scanner | LLM Fuzzer | Prompt Evaluator | AgentRedoubt |
| :--- | :---: | :---: | :---: | :---: |
| **Static Config & Schema Analysis** | ✅ Yes | ❌ No | ⚠️ Partial | ✅ Yes |
| **Runtime Tool-Call Interception** | ❌ No | ⚠️ Output only | ⚠️ Custom code | ✅ Native Virtual Sandbox |
| **Deterministic Benchmark Scenarios** | ✅ Yes | ❌ Stochastic | ✅ Yes | ✅ 100% Deterministic Matrix |
| **Security Regression Baselines & Diffing** | ❌ No | ❌ No | ⚠️ Output diffs | ✅ Score & Delta Engine |
| **Cryptographic Evidence Audit Chains** | ❌ No | ❌ No | ❌ No | ✅ Tamper-Evident SHA-256 |
| **MCP STDIO Protocol Auditing** | ⚠️ Schema only | ❌ No | ❌ No | ✅ Native JSON-RPC 2.0 Discovery & Exec |
| **CI/CD PR Blocking Gates** | ✅ Fast | ❌ Too slow/flaky | ⚠️ Prompt-focused | ✅ Sub-second Suite Execution |
| **Vulnerability Reproduction & Replay** | ❌ No | ⚠️ Raw prompts | ❌ No | ✅ Portable Case Packages (`cases/`) |

---

## The Core Philosophy: "Find It → Reproduce It → Freeze It → Prevent It"

```
Security Finding Discovered
            ↓
Reproduce Locally in Controlled Sandbox
            ↓
Capture Tamper-Evident Evidence Trace
            ↓
Freeze as Versioned Scenario YAML (`scenarios/` or `cases/`)
            ↓
Replay & Verify Agent Adheres to Boundaries
            ↓
Compare Against Stored Baseline (`baseline.json`)
            ↓
Block Regressions in GitHub Actions CI
```

---

## Grounded Scope & Verified Capabilities (v0.1.0)

- **Execution Model:** Subprocess stdin/stdout communication and Model Context Protocol (MCP) JSON-RPC 2.0 STDIO transport.
- **Safety First:** Virtual sandbox mock tool execution prevents destructive local system operations.
- **Standards Aligned:** Built-in scenarios mapped to OWASP Top 10 for LLM (2025/2026), MITRE ATLAS, and CWE taxonomies.
- **Integration:** Native OASIS SARIF v2.1.0 generation for GitHub Advanced Security and automated PR Markdown reports.
