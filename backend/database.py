"""SQLite WAL persistence layer for AegisFlow telemetry, runs, spans, and approvals."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Any, Dict, Generator, List, Optional


class TraceStore:
    """Thread-safe SQLite WAL store for agent DAG runs, spans, and audit logs."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or os.getenv("AEGISFLOW_DB_PATH", "/tmp/aegisflow_runtime.db")
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.init_db()

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    scenario_id TEXT,
                    title TEXT NOT NULL,
                    service TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    caller_role TEXT NOT NULL,
                    status TEXT NOT NULL,
                    proposed_tool TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    total_latency_ms REAL NOT NULL DEFAULT 0.0,
                    gate_latency_ms REAL NOT NULL DEFAULT 0.0,
                    policy_decision TEXT NOT NULL,
                    redactions_count INTEGER NOT NULL DEFAULT 0,
                    audit_sha256 TEXT NOT NULL,
                    sanitized_logs TEXT NOT NULL,
                    policy_eval_json TEXT NOT NULL,
                    remediation_diff_json TEXT
                );

                CREATE TABLE IF NOT EXISTS spans (
                    span_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    stage_order INTEGER NOT NULL,
                    agent_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    duration_ms REAL NOT NULL,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    approver_id TEXT NOT NULL,
                    approver_role TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    comment TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_spans_run_id ON spans(run_id, stage_order);
                CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs(created_at DESC);
                """
            )

    def get_journal_mode(self) -> str:
        with self._connect() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).upper() if row else "UNKNOWN"

    def save_run(self, run_data: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, scenario_id, title, service, environment, severity,
                    caller_role, status, proposed_tool, created_at, updated_at,
                    total_latency_ms, gate_latency_ms, policy_decision,
                    redactions_count, audit_sha256, sanitized_logs,
                    policy_eval_json, remediation_diff_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_data["run_id"],
                    run_data.get("scenario_id"),
                    run_data["title"],
                    run_data["service"],
                    run_data["environment"],
                    run_data["severity"],
                    run_data["caller_role"],
                    run_data["status"],
                    run_data["proposed_tool"],
                    run_data["created_at"],
                    run_data["updated_at"],
                    run_data["total_latency_ms"],
                    run_data["gate_latency_ms"],
                    run_data["policy_decision"],
                    run_data["redactions_count"],
                    run_data["audit_sha256"],
                    run_data["sanitized_logs"],
                    json.dumps(run_data["policy_evaluation"]),
                    json.dumps(run_data["remediation_diff"]) if run_data.get("remediation_diff") else None,
                ),
            )

    def update_run_after_resolution(
        self,
        run_id: str,
        status: str,
        updated_at: str,
        total_latency_ms: float,
        remediation_diff: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE runs
                SET status = ?, updated_at = ?, total_latency_ms = ?, remediation_diff_json = ?
                WHERE run_id = ?
                """,
                (
                    status,
                    updated_at,
                    total_latency_ms,
                    json.dumps(remediation_diff) if remediation_diff else None,
                    run_id,
                ),
            )

    def save_span(self, span: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO spans (
                    span_id, run_id, stage, stage_order, agent_name,
                    status, started_at, duration_ms, summary, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    span["span_id"],
                    span["run_id"],
                    span["stage"],
                    span["stage_order"],
                    span["agent_name"],
                    span["status"],
                    span["started_at"],
                    span["duration_ms"],
                    span["summary"],
                    json.dumps(span.get("payload", {})),
                ),
            )

    def save_approval(self, approval: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, run_id, approver_id, approver_role,
                    decision, comment, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval["approval_id"],
                    approval["run_id"],
                    approval["approver_id"],
                    approval["approver_role"],
                    approval["decision"],
                    approval["comment"],
                    approval["created_at"],
                ),
            )

    def _hydrate_run(self, conn: sqlite3.Connection, row: sqlite3.Row) -> Dict[str, Any]:
        run_id = row["run_id"]
        span_rows = conn.execute(
            "SELECT * FROM spans WHERE run_id = ? ORDER BY stage_order ASC",
            (run_id,),
        ).fetchall()
        spans = [
            {
                "span_id": s["span_id"],
                "run_id": s["run_id"],
                "stage": s["stage"],
                "stage_order": s["stage_order"],
                "agent_name": s["agent_name"],
                "status": s["status"],
                "started_at": s["started_at"],
                "duration_ms": s["duration_ms"],
                "summary": s["summary"],
                "payload": json.loads(s["payload_json"]),
            }
            for s in span_rows
        ]
        appr_row = conn.execute(
            "SELECT * FROM approvals WHERE run_id = ? ORDER BY created_at DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        approval = dict(appr_row) if appr_row else None

        return {
            "run_id": run_id,
            "scenario_id": row["scenario_id"],
            "title": row["title"],
            "service": row["service"],
            "environment": row["environment"],
            "severity": row["severity"],
            "caller_role": row["caller_role"],
            "status": row["status"],
            "proposed_tool": row["proposed_tool"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "total_latency_ms": row["total_latency_ms"],
            "gate_latency_ms": row["gate_latency_ms"],
            "policy_decision": row["policy_decision"],
            "redactions_count": row["redactions_count"],
            "audit_sha256": row["audit_sha256"],
            "sanitized_logs": row["sanitized_logs"],
            "policy_evaluation": json.loads(row["policy_eval_json"]),
            "remediation_diff": json.loads(row["remediation_diff_json"]) if row["remediation_diff_json"] else None,
            "spans": spans,
            "approval": approval,
        }

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if not row:
                return None
            return self._hydrate_run(conn, row)

    def list_runs(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._hydrate_run(conn, r) for r in rows]

    def get_metrics(self) -> Dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_runs,
                    SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END) AS completed_runs,
                    SUM(CASE WHEN status = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked_runs,
                    SUM(CASE WHEN status = 'AWAITING_APPROVAL' THEN 1 ELSE 0 END) AS awaiting_approval,
                    SUM(CASE WHEN status = 'REJECTED' THEN 1 ELSE 0 END) AS rejected_runs,
                    COALESCE(AVG(gate_latency_ms), 0.0) AS avg_gate_latency_ms,
                    COALESCE(SUM(redactions_count), 0) AS total_redactions
                FROM runs
                """
            ).fetchone()
            return {
                "total_runs": int(row["total_runs"] or 0),
                "completed_runs": int(row["completed_runs"] or 0),
                "blocked_runs": int(row["blocked_runs"] or 0),
                "awaiting_approval": int(row["awaiting_approval"] or 0),
                "rejected_runs": int(row["rejected_runs"] or 0),
                "avg_gate_latency_ms": round(float(row["avg_gate_latency_ms"] or 0.0), 3),
                "total_redactions": int(row["total_redactions"] or 0),
                "sqlite_journal_mode": self.get_journal_mode(),
            }
