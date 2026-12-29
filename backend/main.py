"""FastAPI application entrypoint for AegisFlow Policy-Gated 4-Agent Runtime."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse

from backend import __version__
from backend.database import TraceStore
from backend.models import ApprovalRequest, IncidentRequest, RunResponse
from backend.orchestrator import AegisFlowOrchestrator, PRESET_SCENARIOS
from backend.policy_engine import POLICY_CATALOG


BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_HTML = BASE_DIR / "frontend" / "index.html"


def create_app(db_path: str | None = None) -> FastAPI:
    app = FastAPI(
        title="AegisFlow — Policy-Gated 4-Agent Runtime",
        version=__version__,
        description=(
            "Deterministic RBAC/ABAC Policy-Gated Multi-Agent Incident Remediation Runtime "
            "with SQLite WAL Telemetry & Human-in-the-Loop Pause/Resume."
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    store = TraceStore(db_path=db_path or os.getenv("AEGISFLOW_DB_PATH"))
    orchestrator = AegisFlowOrchestrator(store=store)
    app.state.store = store
    app.state.orchestrator = orchestrator

    @app.get("/", include_in_schema=False)
    def serve_console() -> FileResponse:
        if not FRONTEND_HTML.exists():
            raise HTTPException(status_code=500, detail="Console UI missing")
        return FileResponse(str(FRONTEND_HTML), media_type="text/html")

    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "aegisflow-runtime",
            "version": __version__,
            "sqlite_journal_mode": store.get_journal_mode(),
            "policy_rules_loaded": len(POLICY_CATALOG),
            "deterministic_mode": True,
        }

    @app.get("/api/metrics")
    def metrics() -> Dict[str, Any]:
        return store.get_metrics()

    @app.get("/api/policies")
    def policies() -> List[Dict[str, str]]:
        return POLICY_CATALOG

    @app.get("/api/scenarios")
    def scenarios() -> List[Dict[str, Any]]:
        return PRESET_SCENARIOS

    @app.post("/api/runs", response_model=RunResponse)
    def create_run(req: IncidentRequest) -> Dict[str, Any]:
        return orchestrator.start_run(req)

    @app.get("/api/runs", response_model=List[RunResponse])
    def list_runs(limit: int = 25) -> List[Dict[str, Any]]:
        return store.list_runs(limit=min(max(limit, 1), 100))

    @app.get("/api/runs/{run_id}", response_model=RunResponse)
    def get_run(run_id: str) -> Dict[str, Any]:
        run = store.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        return run

    @app.post("/api/runs/{run_id}/approve", response_model=RunResponse)
    def approve_or_reject_run(run_id: str, approval: ApprovalRequest) -> Dict[str, Any]:
        try:
            return orchestrator.resolve_approval(run_id, approval)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/runs/{run_id}/events")
    async def stream_run_events(run_id: str) -> StreamingResponse:
        run = store.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")

        async def event_generator():
            for span in run["spans"]:
                payload = json.dumps({"event": "span", "data": span})
                yield f"data: {payload}\n\n"
                await asyncio.sleep(0.01)
            done_payload = json.dumps(
                {
                    "event": "run_state",
                    "data": {
                        "run_id": run["run_id"],
                        "status": run["status"],
                        "policy_decision": run["policy_decision"],
                        "audit_sha256": run["audit_sha256"],
                    },
                }
            )
            yield f"data: {done_payload}\n\n"

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    return app


app = create_app()
