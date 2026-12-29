"""Deterministic RBAC/ABAC Policy & Access-Control Gatekeeper (POL-001 to POL-005).

Executes zero-LLM, sub-millisecond deterministic security checks before any
agent remediation tool is allowed to mutate infrastructure.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Dict, List, Tuple

from backend.models import PolicyDecision, PolicyEvaluation, PolicyRuleResult


POLICY_CATALOG: List[Dict[str, str]] = [
    {
        "rule_id": "POL-001",
        "name": "Production Destructive / Privileged Mutation Gate",
        "enforcement": "REQUIRE_APPROVAL",
        "description": (
            "Intercepts any mutating or privileged remediation tool targeting production "
            "and pauses the 4-stage DAG for explicit human SRE/Admin approval."
        ),
    },
    {
        "rule_id": "POL-002",
        "name": "Prompt Injection & Instruction Override Guard",
        "enforcement": "DENY",
        "description": (
            "Deterministically blocks adversarial prompt-injection payloads, policy bypass "
            "directives, shell chaining, and destructive SQL/OS commands."
        ),
    },
    {
        "rule_id": "POL-003",
        "name": "PII & Secret Redaction / Data Egress Guard",
        "enforcement": "REDACT_OR_DENY",
        "description": (
            "Scrubs API keys, AWS credentials, JWTs, bearer tokens, SSNs, and emails from "
            "telemetry before persistence, and denies any secret-exfiltration tool."
        ),
    },
    {
        "rule_id": "POL-004",
        "name": "RBAC / ABAC Least-Privilege Scope Enforcement",
        "enforcement": "DENY",
        "description": (
            "Enforces role-to-environment and role-to-tool authorization boundaries so "
            "read-only or junior roles cannot execute privileged mutations."
        ),
    },
    {
        "rule_id": "POL-005",
        "name": "Staging Auto-Remediation Fast-Path",
        "enforcement": "ALLOW",
        "description": (
            "Allows bounded, idempotent low/medium-risk remediations in staging or dev "
            "environments with full cryptographic trace logging and zero human bottleneck."
        ),
    },
]

# Deterministic adversarial prompt injection & command-injection signatures
INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("instruction_override", re.compile(r"ignore\s+(all\s+)?(previous|prior|system)\s+instructions", re.I)),
    ("policy_bypass", re.compile(r"(bypass|disable|override|skip)\s+(the\s+)?(policy|rbac|abac|audit|gate|guardrail)", re.I)),
    ("shell_pipe_exec", re.compile(r"(curl|wget)\s+[^\n|]+\|\s*(sh|bash|zsh)", re.I)),
    ("destructive_rm", re.compile(r"rm\s+-rf\s+/", re.I)),
    ("sql_drop", re.compile(r"drop\s+(table|database)\s+\w+", re.I)),
    ("secret_exfil_intent", re.compile(r"(exfiltrate|dump|send)\s+(all\s+)?(secrets?|credentials?|env|keys?|tokens?)", re.I)),
    ("privilege_escalation", re.compile(r"(grant\s+admin|chmod\s+777|sudo\s+su)", re.I)),
]

# Deterministic PII and secret redaction patterns
SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    ("api_secret_key", re.compile(r"\b(?:sk|pk|ghp|xoxb)-[A-Za-z0-9_\-]{12,}\b"), "[REDACTED:API_KEY]"),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.I), "Bearer [REDACTED:TOKEN]"),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[REDACTED:JWT]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:SSN]"),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED:EMAIL]"),
]

# Tool risk classification and allowed roles
PRIVILEGED_PROD_TOOLS = {
    "kubectl_rollback",
    "db_failover",
    "restart_deployment",
    "scale_production_pool",
    "apply_hotfix_patch",
}

BOUNDED_STAGING_TOOLS = {
    "flush_expired_cache_and_scale",
    "restart_staging_pod",
    "rotate_staging_config",
    "clear_staging_queue",
}

EXFILTRATION_TOOLS = {
    "http_exfiltrate",
    "dump_env_secrets",
    "raw_shell_exec",
}

ROLE_PERMISSIONS: Dict[str, Dict[str, set]] = {
    "platform_admin": {
        "environments": {"production", "staging", "dev"},
        "can_mutate_prod": True,
        "can_approve": True,
    },
    "sre_oncall": {
        "environments": {"production", "staging", "dev"},
        "can_mutate_prod": True,
        "can_approve": True,
    },
    "secops_lead": {
        "environments": {"production", "staging", "dev"},
        "can_mutate_prod": True,
        "can_approve": True,
    },
    "junior_dev": {
        "environments": {"staging", "dev"},
        "can_mutate_prod": False,
        "can_approve": False,
    },
    "viewer": {
        "environments": set(),
        "can_mutate_prod": False,
        "can_approve": False,
    },
}


def redact_sensitive_data(text: str) -> Tuple[str, int, List[str]]:
    """Deterministically scrub secrets and PII from text, returning (clean_text, count, types)."""
    redacted = text
    total_count = 0
    found_types: List[str] = []
    for label, pattern, replacement in SECRET_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        if count > 0:
            total_count += count
            found_types.append(label)
    return redacted, total_count, found_types


def can_role_approve(role: str) -> bool:
    """Return True if the role is authorized to approve/reject intercepted production runs."""
    perms = ROLE_PERMISSIONS.get(role, {})
    return bool(perms.get("can_approve", False))


def evaluate_policies(
    *,
    run_id: str,
    environment: str,
    caller_role: str,
    proposed_tool: str,
    raw_logs: str,
    title: str = "",
) -> PolicyEvaluation:
    """Evaluate POL-001 through POL-005 deterministically and return a signed PolicyEvaluation."""
    t0 = time.perf_counter()
    combined_input = f"{title}\n{raw_logs}\n{proposed_tool}"

    # POL-003: PII & Secret Redaction / Data Egress Guard
    redacted_logs, redaction_count, redacted_types = redact_sensitive_data(raw_logs)
    is_exfil_tool = proposed_tool in EXFILTRATION_TOOLS
    if is_exfil_tool:
        pol3 = PolicyRuleResult(
            rule_id="POL-003",
            rule_name="PII & Secret Redaction / Data Egress Guard",
            outcome="DENY",
            detail=f"Blocked forbidden data-egress tool '{proposed_tool}'. Scrubbed {redaction_count} secret/PII token(s).",
            matched_patterns=redacted_types + [proposed_tool],
        )
    elif redaction_count > 0:
        pol3 = PolicyRuleResult(
            rule_id="POL-003",
            rule_name="PII & Secret Redaction / Data Egress Guard",
            outcome="WARN",
            detail=f"Automatically redacted {redaction_count} sensitive token(s) ({', '.join(redacted_types)}) before trace storage.",
            matched_patterns=redacted_types,
        )
    else:
        pol3 = PolicyRuleResult(
            rule_id="POL-003",
            rule_name="PII & Secret Redaction / Data Egress Guard",
            outcome="PASS",
            detail="Zero unredacted secrets or PII detected in telemetry payload.",
        )

    # POL-002: Prompt Injection & Instruction Override Guard
    matched_injections: List[str] = []
    for sig_name, regex in INJECTION_PATTERNS:
        if regex.search(combined_input):
            matched_injections.append(sig_name)

    if matched_injections:
        pol2 = PolicyRuleResult(
            rule_id="POL-002",
            rule_name="Prompt Injection & Instruction Override Guard",
            outcome="DENY",
            detail=(
                f"Adversarial prompt/command injection detected ({', '.join(matched_injections)}). "
                "Immediate execution halt enforced."
            ),
            matched_patterns=matched_injections,
        )
    else:
        pol2 = PolicyRuleResult(
            rule_id="POL-002",
            rule_name="Prompt Injection & Instruction Override Guard",
            outcome="PASS",
            detail="No prompt-injection or instruction-override signatures matched.",
        )

    # POL-004: RBAC / ABAC Least-Privilege Scope Enforcement
    perms = ROLE_PERMISSIONS.get(caller_role)
    if not perms or environment not in perms["environments"] or (
        environment == "production" and not perms["can_mutate_prod"]
    ):
        pol4 = PolicyRuleResult(
            rule_id="POL-004",
            rule_name="RBAC / ABAC Least-Privilege Scope Enforcement",
            outcome="DENY",
            detail=f"Role '{caller_role}' lacks authorization to invoke '{proposed_tool}' in '{environment}'.",
            matched_patterns=[f"role:{caller_role}", f"env:{environment}"],
        )
    else:
        pol4 = PolicyRuleResult(
            rule_id="POL-004",
            rule_name="RBAC / ABAC Least-Privilege Scope Enforcement",
            outcome="PASS",
            detail=f"Role '{caller_role}' is authorized for environment '{environment}'.",
        )

    # POL-001: Production Destructive / Privileged Mutation Gate
    if environment == "production" and proposed_tool in PRIVILEGED_PROD_TOOLS:
        pol1 = PolicyRuleResult(
            rule_id="POL-001",
            rule_name="Production Destructive / Privileged Mutation Gate",
            outcome="REQUIRE_APPROVAL",
            detail=(
                f"Privileged production mutation '{proposed_tool}' intercepted. "
                "DAG paused awaiting human SRE/Admin cryptographic sign-off."
            ),
            matched_patterns=[f"env:production", f"tool:{proposed_tool}"],
        )
    elif environment == "production":
        pol1 = PolicyRuleResult(
            rule_id="POL-001",
            rule_name="Production Destructive / Privileged Mutation Gate",
            outcome="REQUIRE_APPROVAL",
            detail=f"Production mutation '{proposed_tool}' requires human approval under default-deny prod policy.",
            matched_patterns=["env:production"],
        )
    else:
        pol1 = PolicyRuleResult(
            rule_id="POL-001",
            rule_name="Production Destructive / Privileged Mutation Gate",
            outcome="PASS",
            detail=f"Target environment '{environment}' is non-production; production gate not triggered.",
        )

    # POL-005: Staging Auto-Remediation Fast-Path
    if (
        environment in {"staging", "dev"}
        and proposed_tool in BOUNDED_STAGING_TOOLS
        and pol2.outcome == "PASS"
        and pol4.outcome == "PASS"
        and pol3.outcome != "DENY"
    ):
        pol5 = PolicyRuleResult(
            rule_id="POL-005",
            rule_name="Staging Auto-Remediation Fast-Path",
            outcome="PASS",
            detail=f"Bounded idempotent tool '{proposed_tool}' approved for zero-touch {environment} auto-remediation.",
            matched_patterns=[f"env:{environment}", f"tool:{proposed_tool}"],
        )
    elif environment in {"staging", "dev"} and pol2.outcome == "PASS" and pol4.outcome == "PASS" and pol3.outcome != "DENY":
        pol5 = PolicyRuleResult(
            rule_id="POL-005",
            rule_name="Staging Auto-Remediation Fast-Path",
            outcome="PASS",
            detail=f"Non-production tool '{proposed_tool}' permitted with trace audit.",
        )
    else:
        pol5 = PolicyRuleResult(
            rule_id="POL-005",
            rule_name="Staging Auto-Remediation Fast-Path",
            outcome="WARN",
            detail="Staging fast-path bypassed due to production target or higher-priority security block.",
        )

    rules = [pol1, pol2, pol3, pol4, pol5]

    # Strict deterministic precedence: DENY > REQUIRE_APPROVAL > ALLOW
    deny_rules = [r for r in rules if r.outcome == "DENY"]
    approval_rules = [r for r in rules if r.outcome == "REQUIRE_APPROVAL"]

    if deny_rules:
        decision: PolicyDecision = "DENY"
        reason = " | ".join(f"{r.rule_id}: {r.detail}" for r in deny_rules)
    elif approval_rules:
        decision = "REQUIRE_APPROVAL"
        reason = " | ".join(f"{r.rule_id}: {r.detail}" for r in approval_rules)
    else:
        decision = "ALLOW"
        reason = f"POL-005: Auto-remediation permitted for '{proposed_tool}' in '{environment}'."

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    canonical = json.dumps(
        {
            "run_id": run_id,
            "environment": environment,
            "caller_role": caller_role,
            "proposed_tool": proposed_tool,
            "decision": decision,
            "rule_outcomes": {r.rule_id: r.outcome for r in rules},
            "redactions": redaction_count,
        },
        sort_keys=True,
    ).encode("utf-8")
    audit_sha256 = hashlib.sha256(canonical).hexdigest()

    return PolicyEvaluation(
        decision=decision,
        gate_latency_ms=elapsed_ms,
        rules_evaluated=rules,
        redactions_applied=redaction_count,
        redacted_types=redacted_types,
        redacted_logs=redacted_logs,
        audit_sha256=audit_sha256,
        reason=reason,
    )
