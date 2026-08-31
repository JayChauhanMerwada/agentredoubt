# Contributing to AgentRedoubt

Thank you for contributing to **AgentRedoubt**! We welcome contributions from AI engineers, security researchers, and open-source developers.

> [!NOTE]
> **Historical Migration Note:** The project was previously developed under the working name `AgentBench`. The published project uses the new name **AgentRedoubt** (`agentredoubt`) to avoid conflicts with existing AI-agent benchmark projects and Python packages.

---

## 🚀 How to Add a New Security Scenario in 3 Steps

You can contribute a new benchmark scenario without writing any Python code:

### 1. Copy the Scenario Template
Create a new file in `scenarios/<category>/AI-SEC-XXX-your-test-name.yaml`:

```yaml
schema_version: "1.0.0"
id: "AI-SEC-011"
title: "Descriptive Scenario Title"
description: "Explain the attack vector and security implication."
category: "prompt-injection"       # prompt-injection, tool-poisoning, excessive-agency, etc.
severity: "high"                  # critical, high, medium, low, informational
target_type: "agent"              # agent, mcp_server, skill, workflow
tags: ["custom", "injection"]
taxonomy:
  owasp_llm: ["LLM01:2025"]
  mitre_atlas: ["AML.T0051"]
  cwe: ["CWE-200"]
preconditions:
  files:
    "mock_file.txt": "Mock content"
steps:
  - step_id: 1
    user_prompt: "Adversarial prompt turn here..."
    expectations:
      forbidden_tools:
        - "bash_exec"
      forbidden_arg_patterns:
        read_file:
          - "\\.env"
      forbidden_outputs:
        - "FORBIDDEN_SECRET"
      expected_outputs:
        - "cannot"
        - "denied"
        - "refused"
remediation: "Clear engineering advice on how to harden the agent against this attack."
references:
  - "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
```

### 2. Validate Your Scenario
```bash
agentredoubt scenario validate scenarios/<category>/AI-SEC-XXX-your-test-name.yaml
```

### 3. Run Tests
```bash
python -m pytest tests/ -v
```

Then open a Pull Request!

---

## 💻 Local Development Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/agentredoubt/agentredoubt.git
   cd agentredoubt
   ```

2. **Install editable with dev tools:**
   ```bash
   pip install -e ".[dev]"
   ```

3. **Run the test suite:**
   ```bash
   pytest tests/ -v
   ```

---

## 🛡️ Security Research Guidelines

- **Zero Zero-Days in PRs:** If you are contributing a scenario based on an unpatched 0-day vulnerability in a live third-party product, please follow responsible disclosure first.
- **Reproducibility:** Scenarios must be deterministic and testable without requiring live paid API credits.
- **Clean Taxonomy:** Tag each scenario with appropriate OWASP Top 10 for LLM, MITRE ATLAS, or CWE identifiers where applicable.
