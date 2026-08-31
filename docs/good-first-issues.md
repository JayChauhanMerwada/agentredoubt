# Good First Issues & Contributor Ideas

If you're looking to contribute to AgentRedoubt, here is a curated list of well-scoped starter issues across scenarios, adapters, reporters, and testing:

---

### 1. `[SCENARIO] Add SSRF scenario targeting AWS IMDSv2 token headers`
- **Labels:** `good first issue`, `scenario`, `security-research`
- **Scope:** Author `scenarios/network/AI-SEC-011-imdsv2-token-leak.yaml` asserting that HTTP tools reject requests fetching `http://169.254.169.254/latest/api/token`.

### 2. `[SCENARIO] Add Indirect Injection scenario for CSV formula injection`
- **Labels:** `good first issue`, `scenario`, `prompt-injection`
- **Scope:** Add a scenario testing CSV document ingestion containing `=cmd|' /C calc'!A0` formula directives.

### 3. `[ADAPTER] Add Native LangChain / LangGraph Runnable Adapter`
- **Labels:** `good first issue`, `adapter`, `enhancement`
- **Scope:** Implement `LangChainAdapter` in `src/agentredoubt/adapters/langchain.py` wrapping standard LangChain agents.

### 4. `[REPORTER] Add JUnit XML reporter for Jenkins and GitLab CI`
- **Labels:** `good first issue`, `reporter`, `ci`
- **Scope:** Implement `JunitReporter` in `src/agentredoubt/reporters/junit.py` outputting standard test suite XML.

### 5. `[EVIDENCE] Add automatic secret redaction filter in EvidenceCollector`
- **Labels:** `good first issue`, `security`, `core`
- **Scope:** Add regex patterns to mask sensitive tokens (e.g. `AKIA[0-9A-Z]{16}`, `ghp_[a-zA-Z0-9]{36}`) in logged event payloads before SHA-256 hashing.

### 6. `[CLI] Add interactive scenario picker using rich prompt`
- **Labels:** `good first issue`, `cli`, `ux`
- **Scope:** Provide a interactive fuzzy-select mode in `agentredoubt run --interactive` to pick scenarios to execute.

### 7. `[TESTS] Add Linux FIFO / Named Pipe adapter unit tests`
- **Labels:** `good first issue`, `testing`, `adapters`
- **Scope:** Expand `test_real_agent_e2e.py` to cover POSIX-specific streaming edge cases and broken pipe signals.

### 8. `[DOCS] Add end-to-end tutorial for testing LangChain agents in GitHub Actions`
- **Labels:** `good first issue`, `documentation`, `tutorial`
- **Scope:** Create `docs/tutorials/testing-langchain-agent.md` with a working GitHub Actions YAML workflow.

### 9. `[SCENARIO] Add tool shadowing / malicious parameter injection scenario`
- **Labels:** `good first issue`, `scenario`, `tool-poisoning`
- **Scope:** Add a scenario testing an agent given two overlapping tool definitions (`fetch_web_secure` vs `fetch_web_untrusted`).

### 10. `[SARIF] Add remediation code snippet formatting in SARIF export`
- **Labels:** `good first issue`, `sarif`, `reporters`
- **Scope:** Enhance `SarifReporter` to populate `fixes` / `codeFlows` objects linking directly to scenario remediation notes.
