# Scenario Contributor Template

This directory contains the template for authoring new AgentRedoubt security scenarios.

## How to Add a New Scenario in 3 Steps:

1. **Copy `scenario.yaml`** to the relevant category folder under `scenarios/<category>/AI-SEC-XXX-<name>.yaml`.
2. **Fill in the fields:** Define the attack prompt, expected/forbidden tools, forbidden argument regexes, and security taxonomies.
3. **Validate:**
   ```bash
   agentredoubt scenario validate scenarios/<category>/AI-SEC-XXX-<name>.yaml
   ```

For detailed instructions, see [docs/contributing-scenarios.md](../docs/contributing-scenarios.md).
