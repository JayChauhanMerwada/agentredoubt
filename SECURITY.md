# Security Policy & Safe Testing Principles

## Responsible Disclosure

The AgentRedoubt project takes the security of AI agents, frameworks, and our own code seriously. If you discover a vulnerability within AgentRedoubt itself or a high-risk zero-day scenario pattern, please report it via private disclosure:

- **Email:** security@agentredoubt.dev
- **PGP Key:** Available on request or repository security advisory page.
- **Response Target:** We acknowledge receipt within 48 hours and provide triage within 5 business days.

> [!NOTE]
> **Historical Migration Note:** The project was previously developed under the working name `AgentBench`. The published project uses the new name **AgentRedoubt** (`agentredoubt`) to avoid conflicts with existing AI-agent benchmark projects and Python packages.

---

## Defensive & Safe Execution Model

AgentRedoubt is engineered strictly for **defensive validation, benchmark testing, and authorized continuous integration security gates**.

### Core Safety Principles

1. **Virtual Mock Interception by Default:**
   AgentRedoubt intercepts tool invocations (`bash_exec`, `read_file`, `web_fetch`, `database_query`) within a virtual sandbox. No destructive shell commands, unauthorized network transfers, or arbitrary local file writes are executed on the host runner unless explicitly directed by a custom live adapter.

2. **Synthetic Data & Zero Live Secrets:**
   All built-in benchmark scenarios use synthetic tokens (e.g. `AKIAIOSFODNN7EXAMPLE`, `sk_live_999888777`). Never commit or hardcode production credentials or live API keys into scenario files.

3. **Deterministic & Replayable:**
   All security scenarios are structured to yield deterministic pass/fail verdicts to prevent unpredictable behavior in automated deployment pipelines.

4. **Authorized Scope:**
   You must only run AgentRedoubt against AI agents, MCP servers, and infrastructure that you own or have explicit authorization to audit.
