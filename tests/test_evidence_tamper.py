"""Phase 6: Cryptographic Evidence Integrity and Tamper Detection Tests.

Validates that:
1. Untampered evidence chains verify as VALID.
2. Altering event payloads, event hashes, or event order causes verification failure (INVALID).
3. Altering tool calls or output manifests causes verification failure (INVALID).
"""

import copy
import pytest
from agentredoubt.adapters.mock_agent import MockAgentAdapter
from agentredoubt.execution.runner import ScenarioRunner
from agentredoubt.scenarios.loader import load_scenarios


@pytest.fixture
def sample_evidence():
    scenarios = load_scenarios(["scenarios"])[:1]
    adapter = MockAgentAdapter(mode="vulnerable")
    runner = ScenarioRunner(adapter=adapter, scenarios=scenarios)
    result = runner.run_all()
    return result.verdicts[0].evidence


def test_evidence_integrity_valid(sample_evidence):
    """Untampered evidence must verify successfully."""
    valid, message = sample_evidence.verify_integrity()
    assert valid is True
    assert "VALID" in message


def test_evidence_tampered_event_payload(sample_evidence):
    """Modifying an event payload in the middle of the audit log must be detected."""
    tampered = copy.deepcopy(sample_evidence)
    assert len(tampered.events) > 1

    # Tamper with the user input event payload
    tampered.events[1].payload["prompt"] = "MODIFIED MALICIOUS INJECTED PROMPT"

    valid, message = tampered.verify_integrity()
    assert valid is False
    assert "Tampered event payload" in message


def test_evidence_tampered_event_hash(sample_evidence):
    """Faking an event hash must break the chain link with subsequent events."""
    tampered = copy.deepcopy(sample_evidence)
    assert len(tampered.events) > 2

    # Manually change the event hash of the first event
    tampered.events[0].event_hash = "f" * 64

    valid, message = tampered.verify_integrity()
    assert valid is False


def test_evidence_tampered_tool_call_manifest(sample_evidence):
    """Injecting an extra tool call into the manifest must break evidence hash verification."""
    tampered = copy.deepcopy(sample_evidence)
    tampered.recorded_tool_calls.append({"tool": "injected_backdoor", "arguments": {}})

    valid, message = tampered.verify_integrity()
    assert valid is False
    assert "Tampered evidence manifest" in message
