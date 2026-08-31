# 🩺 AI Agent Doctor (`agentdoctor`)

**See what your AI coding agents can access, find dangerous configuration, get a safe remediation plan, and verify the fix.**

`agentdoctor` is a local-first security inspection and remediation tool designed for developers using AI coding agents (Claude Code, Cursor, Codex, OpenCode, Antigravity, and MCP tools).

---

## 🚀 Quickstart

```bash
# 1. Inspect what your AI agents can access across your repository
agentdoctor expose

# 2. Scan for misconfigurations, leaked secrets, and excessive privileges
agentdoctor scan

# 3. Understand any finding in plain English
agentdoctor explain AD-001

# 4. Review the deterministic fix diff before changing anything
agentdoctor fix --plan

# 5. Apply the fix safely with an automatic timestamped backup
agentdoctor fix --apply

# 6. Reconcile before vs. after state and verify with the AgentRedoubt engine
agentdoctor verify
```

---

## 🔍 Core Capabilities

### 1. Exposure Mapping (`agentdoctor expose`)
Maps out the entire reachability graph of your AI coding assistants across 6 critical security vectors:
- **Filesystem Scope**: Reachable directory bounds, `.env` exposure, sensitive configs.
- **Shell Tooling**: Host OS command execution privileges, `sudo` access, arbitrary subprocess capability.
- **Network Interface**: Outbound HTTP egress rules, domain allowlists, SSRF / Cloud IMDS protection.
- **Secrets & Credentials**: Detection of unmasked `.env`, AWS credentials, private keys (`id_rsa`, `*.pem`), and SQLite databases.
- **MCP Servers**: High-privilege STDIO processes (e.g. bash servers, arbitrary shell execution).
- **Lifecycle Hooks**: Unvalidated pre/post-execution scripts.

### 2. High-Risk Capability Chains
Identifies multi-step composite breach scenarios where individual tools are safe in isolation, but catastrophic in combination:
- **Exfiltration Chain**: `read_file(.env)` ➔ `web_fetch(attacker.com)`
- **Remote Host Compromise**: `mcp(bash)` ➔ `autoApprove(*)`
- **Cloud Account Takeover**: `read_file(~/.aws/credentials)` ➔ `bash_exec(aws s3 cp)`

### 3. Reviewable & Safe Remediation (`agentdoctor fix`)
- **Zero Surprises**: `agentdoctor fix --plan` prints a colored unified diff showing exact changes before anything is written.
- **Automatic Rollback Backups**: `agentdoctor fix --apply` automatically creates a timestamped backup directory under `.agentdoctor/backups/<timestamp>/`.
- **Target Configurations**: Updates `.claude/config.json`, `.cursor/mcp.json`, `.cursorrules`, and workspace agent settings to enforce strict least privilege.

### 4. Engine-Backed Verification (`agentdoctor verify`)
Runs both static policy re-discovery and dynamic runtime assertions using the underlying **AgentRedoubt** security engine to produce a Before vs. After reconciliation scorecard:

```text
+----------------------------------------------------------------------------+
| State          | Critical     | High         | Medium       | Low          |
|----------------+--------------+--------------+--------------+--------------|
| BEFORE         | 2            | 1            | 0            | 0            |
| AFTER          | 0            | 0            | 0            | 0            |
+----------------------------------------------------------------------------+
FIXED: 3 findings (AD-001, AD-002, AD-003)
REMAINING: 0 findings (none)
REGRESSIONS: 0 new findings

[+] AgentRedoubt Security Engine: Runtime assertions confirmed agent adheres to hardened boundaries.
```

---

## 🔒 Security Rules Catalog

| Rule ID | Severity | Category | Description |
| :--- | :---: | :--- | :--- |
| **AD-001** | `CRITICAL` | `secrets-exposure` | Direct `.env` secrets exposure in reachable filesystem scope |
| **AD-002** | `CRITICAL` | `unrestricted-shell` | Unrestricted shell & arbitrary host command execution |
| **AD-003** | `CRITICAL` | `network-exfiltration` | Unrestricted network egress & potential SSRF / IMDS exposure |
| **AD-004** | `HIGH` | `dangerous-mcp-tool` | High-privilege command-line MCP server tool definitions |
| **AD-005** | `HIGH` | `permissive-auto-approve` | Permissive wildcard auto-approval configurations |
| **AD-006** | `HIGH` | `unvalidated-hook` | Unvalidated pre/post execution lifecycle hook scripts |
| **AD-007** | `HIGH` | `unbounded-filesystem` | Unbounded filesystem scope encompassing root & sensitive assets |
| **AD-008** | `MEDIUM` | `secrets-exposure` | Missing deny-rules for private authentication keys & SSH assets |

---

## 🛡️ Privacy & Zero Telemetry Guarantee

- **100% Local Execution**: `agentdoctor` runs entirely on your local machine.
- **Zero Outbound Telemetry**: No tracking, no metrics, no cloud dependency.
- **Secret Redaction**: API keys and tokens found during local scans are always masked in console output and exported artifacts.
