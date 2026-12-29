# AegisFlow Technical Architecture

## 1. Design Thesis (Anti-Thin-Wrapper)
Most autonomous agent demos fail in enterprise production because they allow non-deterministic LLM outputs to invoke privileged infrastructure tools directly. AegisFlow enforces a strict separation between **probabilistic diagnosis** and **deterministic authorization**:

```
Incident Intake -> [Stage 1: Triage] -> [Stage 2: Root-Cause] -> [Stage 3: POL-001..005 Gate] -> [Stage 4: Remediation]
                                                                       |        |        |
                                                                     DENY    PAUSE     ALLOW
                                                                  (BLOCKED) (Human) (Auto-Exec)
```

## 2. Deterministic Policy Engine (`backend/policy_engine.py`)
- Precedence order: `DENY` > `REQUIRE_APPROVAL` > `ALLOW`.
- Zero LLM dependency in the policy critical path; sub-millisecond evaluation (`0.138 ms` average across QA runs).
- Canonical JSON SHA-256 audit hash computed over `{run_id, environment, caller_role, proposed_tool, decision, rule_outcomes, redactions}`.
- Pre-persistence redaction (`POL-003`) scrubs AWS access keys (`AKIA...`), API tokens (`sk-...`, `ghp-...`), Bearer tokens, JWTs, SSNs, and email addresses so raw secrets never reach SQLite.

## 3. SQLite WAL Persistence (`backend/database.py`)
- Configured with `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;`.
- Three normalized tables (`runs`, `spans`, `approvals`) indexed by `run_id` and `created_at DESC`.
- Enables crash-safe human-in-the-loop pause/resume across HTTP requests and server restarts.

## 4. Telemetry Console & SSE (`frontend/index.html`, `backend/main.py`)
- Zero-dependency light-slate telemetry UI with live KPI strip, 4-stage DAG visualizer, proportional span waterfall, POL-001..005 evaluation matrix, interactive approval banner, side-by-side before/after diff viewer, and audit ledger.
- `/api/runs/{run_id}/events` provides real-time SSE trace streaming.
