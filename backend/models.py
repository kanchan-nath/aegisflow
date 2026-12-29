"""Pydantic data models for AegisFlow 4-Agent Policy-Gated Runtime."""
from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


EnvironmentType = Literal["production", "staging", "dev"]
CallerRole = Literal["sre_oncall", "secops_lead", "platform_admin", "junior_dev", "viewer"]
PolicyDecision = Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"]
RunStatus = Literal["RUNNING", "AWAITING_APPROVAL", "COMPLETED", "BLOCKED", "REJECTED"]
RuleOutcome = Literal["PASS", "WARN", "REQUIRE_APPROVAL", "DENY"]


class IncidentRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    service: str = Field(..., min_length=2, max_length=100)
    environment: EnvironmentType = "production"
    severity_hint: Literal["P1", "P2", "P3"] = "P1"
    caller_role: CallerRole = "sre_oncall"
    raw_logs: str = Field(..., min_length=5, max_length=10000)
    proposed_tool: Optional[str] = None
    scenario_id: Optional[str] = None


class PolicyRuleResult(BaseModel):
    rule_id: str
    rule_name: str
    outcome: RuleOutcome
    detail: str
    matched_patterns: List[str] = Field(default_factory=list)


class PolicyEvaluation(BaseModel):
    decision: PolicyDecision
    gate_latency_ms: float
    rules_evaluated: List[PolicyRuleResult]
    redactions_applied: int = 0
    redacted_types: List[str] = Field(default_factory=list)
    redacted_logs: str = ""
    audit_sha256: str
    reason: str


class SpanRecord(BaseModel):
    span_id: str
    run_id: str
    stage: str
    stage_order: int
    agent_name: str
    status: str
    started_at: str
    duration_ms: float
    summary: str
    payload: Dict[str, Any] = Field(default_factory=dict)


class ApprovalRequest(BaseModel):
    approver_id: str = Field(default="kanchan.sre@aegisflow.io", min_length=3, max_length=120)
    approver_role: CallerRole = "sre_oncall"
    decision: Literal["approve", "reject"]
    comment: str = Field(default="Verified blast radius and rollback safety.", max_length=500)


class ApprovalRecord(BaseModel):
    approval_id: str
    run_id: str
    approver_id: str
    approver_role: str
    decision: str
    comment: str
    created_at: str


class RemediationDiff(BaseModel):
    tool_name: str
    target_resource: str
    rollback_token: str
    before_config: str
    after_config: str
    post_check_status: str
    verification_metrics: Dict[str, Any] = Field(default_factory=dict)


class RunResponse(BaseModel):
    run_id: str
    scenario_id: Optional[str] = None
    title: str
    service: str
    environment: EnvironmentType
    severity: str
    caller_role: CallerRole
    status: RunStatus
    proposed_tool: str
    created_at: str
    updated_at: str
    total_latency_ms: float
    gate_latency_ms: float
    policy_decision: PolicyDecision
    redactions_count: int
    audit_sha256: str
    sanitized_logs: str
    spans: List[SpanRecord] = Field(default_factory=list)
    policy_evaluation: Optional[PolicyEvaluation] = None
    remediation_diff: Optional[RemediationDiff] = None
    approval: Optional[ApprovalRecord] = None
