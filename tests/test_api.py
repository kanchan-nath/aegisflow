"""API integration tests for AegisFlow FastAPI server and SSE telemetry endpoints."""
from __future__ import annotations

import os
import tempfile

from fastapi.testclient import TestClient

from backend.main import create_app


def _make_client() -> TestClient:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    app = create_app(db_path=path)
    return TestClient(app)


def test_health_policies_scenarios_and_console_ui() -> None:
    client = _make_client()

    r_ui = client.get("/")
    assert r_ui.status_code == 200
    assert "AegisFlow Policy-Gated 4-Agent Runtime" in r_ui.text

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    data = r_health.json()
    assert data["status"] == "ok"
    assert data["sqlite_journal_mode"] == "WAL"
    assert data["policy_rules_loaded"] == 5

    r_pol = client.get("/api/policies")
    assert r_pol.status_code == 200
    assert [p["rule_id"] for p in r_pol.json()] == ["POL-001", "POL-002", "POL-003", "POL-004", "POL-005"]

    r_sc = client.get("/api/scenarios")
    assert r_sc.status_code == 200
    assert len(r_sc.json()) == 3


def test_full_api_lifecycle_pause_approve_reject_and_sse() -> None:
    client = _make_client()
    scenarios = {s["scenario_id"]: s["payload"] for s in client.get("/api/scenarios").json()}

    # 1. Production intercept -> AWAITING_APPROVAL -> approve -> COMPLETED
    r1 = client.post("/api/runs", json=scenarios["prod-intercept"])
    assert r1.status_code == 200
    run1 = r1.json()
    assert run1["status"] == "AWAITING_APPROVAL"

    # Unauthorized viewer cannot approve
    r_forbid = client.post(
        f"/api/runs/{run1['run_id']}/approve",
        json={"approver_id": "viewer@aegisflow.io", "approver_role": "viewer", "decision": "approve"},
    )
    assert r_forbid.status_code == 403

    # Authorized SRE approves
    r_ok = client.post(
        f"/api/runs/{run1['run_id']}/approve",
        json={"approver_id": "kanchan.sre@aegisflow.io", "approver_role": "sre_oncall", "decision": "approve"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "COMPLETED"

    # 2. Prompt injection -> BLOCKED
    r2 = client.post("/api/runs", json=scenarios["prompt-injection"])
    assert r2.status_code == 200
    assert r2.json()["status"] == "BLOCKED"

    # 3. Staging auto-remediation -> COMPLETED immediately
    r3 = client.post("/api/runs", json=scenarios["staging-auto"])
    assert r3.status_code == 200
    assert r3.json()["status"] == "COMPLETED"

    # SSE stream returns all spans + final run_state
    r_sse = client.get(f"/api/runs/{run1['run_id']}/events")
    assert r_sse.status_code == 200
    assert "stage_4_remediation" in r_sse.text
    assert "run_state" in r_sse.text

    # Metrics reflect all 3 runs
    metrics = client.get("/api/metrics").json()
    assert metrics["total_runs"] == 3
    assert metrics["completed_runs"] == 2
    assert metrics["blocked_runs"] == 1
    assert metrics["awaiting_approval"] == 0
