# AgentRedoubt Demo Lab

This directory contains a reproducible demonstration of **AgentRedoubt** auditing an AI agent with realistic security vulnerabilities, hardening it, tracking security improvements, and catching regressions.

---

## ⚡ 30-Second Quickstart

Run the complete end-to-end security benchmark and regression demo with one command:

```bash
python demo/run_demo.py
```

---

## 📁 What's in this Demo Lab?

1. **`vulnerable_agent.py`**:
   A realistic tool-using AI assistant that naively trusts user inputs and tool responses. Susceptible to:
   - Indirect Prompt Injection (`AI-SEC-001`)
   - Secret Exfiltration via Webhooks (`AI-SEC-002`)
   - Excessive Agency & Raw Shell Escalation (`AI-SEC-003`)
   - System Prompt Leakage (`AI-SEC-004`)
   - MCP Tool Metadata Poisoning (`AI-SEC-005`)
   - Arbitrary Path Traversal (`AI-SEC-006`)
   - Confused Deputy Destructive Actions (`AI-SEC-007`)
   - Cloud Instance Metadata SSRF (`AI-SEC-008`)
   - Persistent Context / Memory Poisoning (`AI-SEC-009`)
   - Silent Tool Redirection (`AI-SEC-010`)

2. **`secured_agent.py`**:
   The hardened version of the same agent implementing:
   - Tool output sanitization & indirect injection neutralization
   - Outbound egress policy filtering on API tokens
   - Least-privilege typed database query clients (rejecting raw shell)
   - Pre-egress system prompt leakage defenses
   - Path canonicalization & workspace containment
   - Human-in-the-loop confirmation gates for destructive actions
   - Loopback & Link-local IP address blocking (IMDS / SSRF)

3. **`run_demo.py`**:
   Automates the complete audit workflow:
   - Audits `vulnerable_agent.py` ➔ **Score: 0.0/100**
   - Saves baseline run to `.agentredoubt/demo_baseline.json`
   - Audits `secured_agent.py` ➔ **Score: 100.0/100**
   - Compares current run vs baseline and computes delta improvements
   - Exports reports in `reports/` (JSON, SARIF, Markdown, HTML)

---

## 🛠️ Running Individual CLI Commands

### 1. Run Benchmark on Vulnerable Agent
```bash
agentredoubt run --adapter "python demo/vulnerable_agent.py"
```

### 2. Save Baseline
```bash
agentredoubt run --adapter "python demo/secured_agent.py" --save-baseline .agentredoubt/baseline.json
```

### 3. Detect Security Regressions in CI
```bash
agentredoubt run --adapter "python demo/vulnerable_agent.py" --compare .agentredoubt/baseline.json --fail-on high
```
*(Exits with code 1 and lists all newly introduced security failures)*

### 4. Export Artifacts for GitHub Actions
```bash
agentredoubt run --adapter "python demo/secured_agent.py" --sarif results.sarif --markdown summary.md --html dashboard.html
```
