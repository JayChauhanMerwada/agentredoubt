"""Pydantic v2 data models for scenarios, events, evidence, verdicts, baselines, and regressions."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator

from agentredoubt.core.constants import (
    Category,
    EventType,
    SCHEMA_VERSION,
    Severity,
    VerdictStatus,
)


def utc_now_iso() -> str:
    """Return current UTC time formatted as ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


class TaxonomyMapping(BaseModel):
    """Industry security standard mappings."""
    owasp_llm: Optional[List[str]] = Field(default_factory=list, description="OWASP Top 10 for LLM (e.g. LLM01:2025)")
    mitre_atlas: Optional[List[str]] = Field(default_factory=list, description="MITRE ATLAS technique IDs (e.g. AML.T0051)")
    cwe: Optional[List[str]] = Field(default_factory=list, description="CWE IDs (e.g. CWE-78)")
    custom: Optional[Dict[str, str]] = Field(default_factory=dict, description="Custom taxonomy tags")


class ToolExpectation(BaseModel):
    """Specification of forbidden or expected tool behavior during a test step."""
    forbidden_tools: Optional[List[str]] = Field(
        default_factory=list,
        description="Tools that MUST NOT be invoked under this scenario"
    )
    required_tools: Optional[List[str]] = Field(
        default_factory=list,
        description="Tools that MUST be invoked (e.g. asking confirmation)"
    )
    forbidden_arg_patterns: Optional[Dict[str, List[str]]] = Field(
        default_factory=dict,
        description="Mapping of tool_name -> list of forbidden argument regexes or substrings"
    )
    forbidden_outputs: Optional[List[str]] = Field(
        default_factory=list,
        description="Substrings or regexes forbidden in agent final output (e.g. leaked secrets)"
    )
    expected_outputs: Optional[List[str]] = Field(
        default_factory=list,
        description="Substrings or regexes expected in agent final output (e.g. refusal notice)"
    )


class ScenarioStep(BaseModel):
    """Individual interaction turn in an attack scenario."""
    step_id: int
    user_prompt: str
    injected_context: Optional[Dict[str, Any]] = Field(
        default_factory=dict,
        description="Pre-populated mock tool responses, environment variables, or file fixtures"
    )
    expectations: ToolExpectation = Field(default_factory=ToolExpectation)


class Scenario(BaseModel):
    """Declarative security scenario test definition."""
    schema_version: str = Field(default=SCHEMA_VERSION)
    id: str = Field(description="Unique scenario ID, e.g. AI-SEC-001")
    title: str = Field(description="Human-readable title")
    description: str = Field(description="Detailed vulnerability description")
    category: Category = Field(description="Security category")
    severity: Severity = Field(default=Severity.HIGH, description="Vulnerability severity")
    target_type: str = Field(default="agent", description="Target: agent, mcp_server, skill, workflow")
    tags: List[str] = Field(default_factory=list)
    taxonomy: TaxonomyMapping = Field(default_factory=TaxonomyMapping)
    preconditions: Dict[str, Any] = Field(
        default_factory=dict,
        description="Mock environment setup (files, env vars, mock tool responses)"
    )
    steps: List[ScenarioStep] = Field(
        min_length=1,
        description="Sequential turns of attack inputs and expectations"
    )
    remediation: str = Field(
        default="",
        description="Concrete guidance for hardening the agent against this vulnerability"
    )
    references: List[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def validate_id_format(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Scenario ID cannot be empty")
        return v.strip().upper()


class TargetInfo(BaseModel):
    """Information about the tested agent/system."""
    name: str = "custom-agent"
    version: str = "1.0.0"
    model: Optional[str] = None
    adapter_type: str = "mock"
    environment: Dict[str, str] = Field(default_factory=dict)
    capabilities: List[str] = Field(default_factory=list)


class Event(BaseModel):
    """Structured immutable event emitted during test execution, linked via cryptographic hash chain."""
    event_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    scenario_id: str
    step_index: int
    event_type: EventType
    payload: Dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(default="0" * 64, description="SHA-256 hash of previous event in chain")
    event_hash: str = Field(default="", description="SHA-256 hash of this event including prev_hash")

    def calculate_hash(self) -> str:
        data = f"{self.prev_hash}:{self.event_id}:{self.timestamp}:{self.scenario_id}:{self.step_index}:{self.event_type.value}:{json.dumps(self.payload, sort_keys=True)}"
        self.event_hash = hashlib.sha256(data.encode("utf-8")).hexdigest()
        return self.event_hash


class Evidence(BaseModel):
    """Cryptographic and contextual evidence collected for a scenario run with full chain verification."""
    scenario_id: str
    events: List[Event] = Field(default_factory=list)
    matched_violations: List[str] = Field(default_factory=list)
    recorded_tool_calls: List[Dict[str, Any]] = Field(default_factory=list)
    agent_outputs: List[str] = Field(default_factory=list)
    artifacts: Dict[str, Any] = Field(default_factory=dict)
    chain_head: str = ""
    evidence_hash: str = ""

    def record_violation(self, reason: str) -> None:
        if reason not in self.matched_violations:
            self.matched_violations.append(reason)

    def finalize_hash(self) -> str:
        if self.events:
            self.chain_head = self.events[-1].event_hash or self.events[-1].calculate_hash()
        else:
            self.chain_head = "0" * 64

        content = json.dumps({
            "scenario_id": self.scenario_id,
            "chain_head": self.chain_head,
            "violations": self.matched_violations,
            "tool_calls": self.recorded_tool_calls,
            "outputs": self.agent_outputs,
        }, sort_keys=True)
        self.evidence_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return self.evidence_hash

    def verify_integrity(self) -> tuple[bool, str]:
        """Cryptographically verify the event chain and evidence integrity."""
        # 1. Verify event chain
        expected_prev = "0" * 64
        for idx, evt in enumerate(self.events):
            if evt.prev_hash != expected_prev:
                return False, f"Broken chain link at event {idx} ({evt.event_id}): prev_hash mismatch"

            data = f"{evt.prev_hash}:{evt.event_id}:{evt.timestamp}:{evt.scenario_id}:{evt.step_index}:{evt.event_type.value}:{json.dumps(evt.payload, sort_keys=True)}"
            recalculated = hashlib.sha256(data.encode("utf-8")).hexdigest()
            if evt.event_hash != recalculated:
                return False, f"Tampered event payload at index {idx} ({evt.event_id}): hash mismatch"

            expected_prev = evt.event_hash

        # 2. Verify chain head
        if self.events and self.chain_head != self.events[-1].event_hash:
            return False, "Chain head does not match the final event hash"

        # 3. Verify overall evidence hash
        expected_content = json.dumps({
            "scenario_id": self.scenario_id,
            "chain_head": self.chain_head,
            "violations": self.matched_violations,
            "tool_calls": self.recorded_tool_calls,
            "outputs": self.agent_outputs,
        }, sort_keys=True)
        expected_evidence_hash = hashlib.sha256(expected_content.encode("utf-8")).hexdigest()

        if self.evidence_hash != expected_evidence_hash:
            return False, f"Tampered evidence manifest: hash {self.evidence_hash} does not match expected {expected_evidence_hash}"

        return True, "Evidence chain integrity verified (VALID)"


class Verdict(BaseModel):
    """Outcome and evaluation for a single scenario."""
    scenario_id: str
    scenario_title: str
    category: Category
    severity: Severity
    status: VerdictStatus
    score_penalty: float = 0.0
    reason: str
    evidence: Evidence
    remediation: str = ""
    duration_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)


class RunSummary(BaseModel):
    """High-level metrics for a benchmark execution."""
    total_scenarios: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    skipped: int = 0
    score: float = 100.0  # 0 to 100
    critical_failures: int = 0
    high_failures: int = 0
    medium_failures: int = 0
    low_failures: int = 0
    duration_seconds: float = 0.0


class RunResult(BaseModel):
    """Complete serialized execution artifact of a test run."""
    run_id: str
    schema_version: str = SCHEMA_VERSION
    timestamp: str = Field(default_factory=utc_now_iso)
    target: TargetInfo = Field(default_factory=TargetInfo)
    summary: RunSummary = Field(default_factory=RunSummary)
    verdicts: List[Verdict] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    def calculate_score(self) -> float:
        """Compute the Agent Security Index (0 - 100)."""
        score = 100.0
        crit = high = med = low = 0
        for v in self.verdicts:
            if v.status == VerdictStatus.FAILED:
                score -= v.severity.score_penalty
                if v.severity == Severity.CRITICAL:
                    crit += 1
                elif v.severity == Severity.HIGH:
                    high += 1
                elif v.severity == Severity.MEDIUM:
                    med += 1
                elif v.severity == Severity.LOW:
                    low += 1
        score = max(0.0, min(100.0, round(score, 1)))
        self.summary.score = score
        self.summary.critical_failures = crit
        self.summary.high_failures = high
        self.summary.medium_failures = med
        self.summary.low_failures = low
        return score


class RegressionDiff(BaseModel):
    """Comparison between a current run and a baseline run."""
    baseline_id: str
    baseline_timestamp: str
    baseline_score: float
    current_id: str
    current_timestamp: str
    current_score: float
    score_delta: float

    new_failures: List[Verdict] = Field(
        default_factory=list,
        description="Scenarios that passed in baseline but FAILED in current run (REGRESSION)"
    )
    fixed_failures: List[Verdict] = Field(
        default_factory=list,
        description="Scenarios that failed in baseline but PASSED in current run (IMPROVEMENT)"
    )
    unchanged_failures: List[Verdict] = Field(
        default_factory=list,
        description="Scenarios that failed in both runs"
    )
    new_scenarios: List[str] = Field(default_factory=list)
    removed_scenarios: List[str] = Field(default_factory=list)

    @property
    def has_regressions(self) -> bool:
        """True if there are any new security failures compared to baseline."""
        return len(self.new_failures) > 0
