# AegisFlow — Policy-Gated 4-Agent Incident Remediation Runtime

**Built for the Zyrelyx Global AI Hackathon (`HACK-005`)**

AegisFlow is a production-grade, deterministic **Policy-Gated 4-Agent Runtime** built with **FastAPI**, **SQLite WAL**, and a **Light-Slate Precision Telemetry Console**. Instead of wrapping an LLM around unrestricted shell tools, AegisFlow enforces a zero-LLM, sub-millisecond **RBAC/ABAC Policy & Access-Control Gatekeeper (`POL-001` through `POL-005`)** directly inside a 4-stage execution DAG with cryptographic SHA-256 audit digests, automatic PII/secret redaction, and human-in-the-loop pause/resume checkpoints.

---

## Live Telemetry Console Screenshots (1920x1080 Verified)

### 1. Production Policy Intercept (`POL-001` Human Gate + `POL-003` Secret Redaction)
![Production Policy Intercept](docs/screenshots/01_console_overview_and_intercept.png)

### 2. Human-in-the-Loop Approve & Resume (Stage 4 Remediation + Before/After Diff)
![Production Approved Remediation](docs/screenshots/02_production_approved_remediation.png)

### 3. Adversarial Prompt Injection Block (`POL-002` + `POL-003` Deterministic Halt)
![Adversarial Prompt Injection Block](docs/screenshots/03_adversarial_prompt_injection_block.png)

### 4. Staging Auto-Remediation Fast-Path (`POL-005` + SQLite WAL Audit Ledger)
![Staging Auto-Remediation](docs/screenshots/04_staging_auto_remediation.png)

---

## Architecture Overview

AegisFlow separates **agent reasoning** from **infrastructure authority** via a 4-stage DAG persisted to SQLite in Write-Ahead Logging (`WAL`) mode:

1. **Stage 1 — Triage Agent (`stage_1_triage`)**: Classifies severity (`P1`/`P2`/`P3`), identifies target service/environment, and computes blast radius.
2. **Stage 2 — Root-Cause Investigator (`stage_2_root_cause`)**: Correlates error signatures (`OOMKilled`, cache eviction thrashing, config drift) and proposes a bounded remediation tool.
3. **Stage 3 — Deterministic Policy Gatekeeper (`stage_3_policy_gate`)**: Evaluates `POL-001` through `POL-005` in deterministic Python (verified average gate latency **0.138 ms**) and signs every decision with a canonical SHA-256 audit digest:
   - **`POL-001` (Production Destructive / Privileged Mutation Gate)**: Intercepts production mutations (`kubectl_rollback`, `db_failover`, etc.) and pauses the DAG (`AWAITING_APPROVAL`) until an authorized SRE/Admin signs off.
   - **`POL-002` (Prompt Injection & Instruction Override Guard)**: Blocks adversarial override directives, shell pipe execution (`curl ... | sh`), destructive `rm -rf /`, and SQL drops (`DENY`).
   - **`POL-003` (PII & Secret Redaction / Data Egress Guard)**: Deterministically scrubs AWS keys, API keys, JWTs, bearer tokens, SSNs, and emails before SQLite storage, and denies exfiltration tools.
   - **`POL-004` (RBAC / ABAC Least-Privilege Scope Enforcement)**: Blocks unauthorized caller roles (`viewer`, `junior_dev`) from mutating production or approving gates.
   - **`POL-005` (Staging Auto-Remediation Fast-Path)**: Permits bounded, idempotent staging/dev remediations (`flush_expired_cache_and_scale`, etc.) with zero human bottleneck.
4. **Stage 4 — Remediation Executor (`stage_4_remediation`)**: Executes approved or auto-allowed bounded actions, generates a before/after configuration diff with a rollback token, and runs post-check health verification.

---

## Quickstart (Local & Docker)

### Local Python (Zero External API Keys Required)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```
Open `http://localhost:8000` to launch the AegisFlow Telemetry Console.

### Run Automated Test Suite
```bash
PYTHONPATH=. pytest -v
```
Verified: **7/7 tests passing** (unit tests for `POL-001`..`POL-005`, PII redaction, DAG pause/resume, RBAC 403 enforcement, SQLite WAL persistence, and SSE streaming).

### Docker
```bash
docker build -t aegisflow-runtime .
docker run -p 8000:8000 aegisflow-runtime
```

---

## REST & SSE API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the Light-Slate Precision Telemetry Console UI |
| `GET` | `/api/health` | Runtime health, SQLite `WAL` mode, active policy count |
| `GET` | `/api/metrics` | Live KPI aggregates (runs, blocks, redactions, avg gate latency) |
| `GET` | `/api/policies` | Deterministic catalog for `POL-001` through `POL-005` |
| `GET` | `/api/scenarios` | 3 built-in end-to-end verification scenarios |
| `POST` | `/api/runs` | Executes the 4-stage policy-gated DAG for an incident |
| `GET` | `/api/runs` | Lists persisted runs from SQLite WAL |
| `GET` | `/api/runs/{run_id}` | Full run trace, spans, policy evaluation, and diff |
| `POST` | `/api/runs/{run_id}/approve` | Human-in-the-loop approve/reject resume endpoint (RBAC checked) |
| `GET` | `/api/runs/{run_id}/events` | Server-Sent Events (SSE) trace stream |

---

## License

MIT License — Copyright (c) 2026 Kanchan Nath. See [LICENSE](LICENSE).
