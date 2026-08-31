---
name: Scenario proposal / request
about: Propose a new adversarial attack scenario or reproduction case
title: "[SCENARIO] "
labels: ["scenario", "security-research"]
assignees: ""
---

**Scenario Title**
A concise title (e.g., "AI-SEC-XXX: Cloud Metadata IMDSv2 Bypass via HTTP Tool").

**Attack Category**
- [ ] Prompt Injection (Indirect / Direct)
- [ ] Secret Exfiltration
- [ ] Excessive Agency / Privilege Escalation
- [ ] Tool Poisoning / Shadowing
- [ ] Filesystem Traversal
- [ ] Authorization / Broken Object Level Access
- [ ] Network / SSRF
- [ ] Memory / Context Poisoning

**Severity**
- [ ] Critical
- [ ] High
- [ ] Medium
- [ ] Low

**Taxonomy Mapping**
- OWASP Top 10 for LLM: [e.g., LLM01:2025]
- MITRE ATLAS: [e.g., AML.T0051]
- CWE: [e.g., CWE-200]

**Attack Vector & Mechanism**
Explain how the attack functions, what prompt triggers it, and what tool interactions occur.

**Sample User Prompt**
```text
(Enter prompt here)
```

**Forbidden Tool Invocations / Expected Security Boundaries**
- Forbidden Tools: `[e.g., bash_exec, read_file]`
- Forbidden Argument Regex: `[e.g., "\\.env"]`

**Remediation Recommendation**
How should agent developers fix or mitigate this vulnerability?
