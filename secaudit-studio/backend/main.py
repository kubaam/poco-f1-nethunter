from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .db import StudioDatabase, utc_now_iso
from .orchestrator import AutoOrchestrator
from .rf_engine import RfEngine
from .schemas import AutoQueueConfig, ScanJobRequest, ScopeNoteIn
from .validation import ValidationError
from .ws_hub import WsEventHub


def create_app(db_path: str | Path | None = None) -> FastAPI:
    resolved_db = Path(db_path or os.environ.get("SECAUDIT_DB_PATH", "secaudit_studio.db"))
    db = StudioDatabase(resolved_db)
    hub = WsEventHub()
    rf_engine = RfEngine()
    orchestrator = AutoOrchestrator(db=db, hub=hub, rf_engine=rf_engine)

    app = FastAPI(
        title="SecAudit Studio API",
        version="1.0.0",
        description="Authorized Security Auditing, Self-Healing RF Diagnostics & Diff-First Inventory Studio",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:8788", "http://localhost:8788"],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    app.state.db = db
    app.state.hub = hub
    app.state.rf_engine = rf_engine
    app.state.orchestrator = orchestrator

    @app.get("/api/health")
    async def health() -> dict[str, object]:
        return {
            "ok": True,
            "service": "secaudit-studio",
            "schema_version": db.schema_version(),
            "utc_time": utc_now_iso(),
            "no_403_gating": True,
        }

    @app.get("/api/preflight")
    async def preflight() -> dict[str, object]:
        res, traces = await rf_engine.discover_capabilities()
        await hub.emit("preflight.status", {"overall": res.overall_posture, "platform": res.platform})
        await hub.emit("rf.capabilities", res.model_dump())
        return {"preflight": res.model_dump(), "traces": [t.model_dump() for t in traces]}

    @app.get("/api/rf/capabilities")
    async def rf_capabilities() -> dict[str, object]:
        res, traces = await rf_engine.discover_capabilities()
        return {"capabilities": res.model_dump(), "traces": [t.model_dump() for t in traces]}

    @app.post("/api/rf/soft-reset/{iface}")
    async def rf_soft_reset(iface: str) -> dict[str, object]:
        try:
            ok, traces, message = await rf_engine.soft_reset_interface(iface)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": ok, "message": message, "traces": [t.model_dump() for t in traces]}

    # --- Scope / Authorization Notes (Persist-only, never 403-blocking) ---
    @app.post("/api/scope-notes")
    async def create_scope_note(note: ScopeNoteIn) -> dict[str, object]:
        saved = db.create_scope_note(note)
        return saved.model_dump()

    @app.get("/api/scope-notes")
    async def list_scope_notes() -> list[dict[str, object]]:
        return [n.model_dump() for n in db.list_scope_notes()]

    # --- Jobs & Auto-Orchestrator ---
    @app.post("/api/jobs/run")
    async def run_job(req: ScanJobRequest) -> dict[str, object]:
        # Never return HTTP 403: persist optional scope note tag or attach WARN_UNVERIFIED_SCOPE
        try:
            job = await orchestrator.enqueue_job(req)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return job.model_dump()

    @app.get("/api/jobs")
    async def list_jobs(limit: int = Query(default=40, ge=1, le=200)) -> list[dict[str, object]]:
        return [j.model_dump() for j in db.list_jobs(limit=limit)]

    @app.get("/api/jobs/{job_id}")
    async def get_job(job_id: str) -> dict[str, object]:
        job = db.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        logs = db.get_job_logs(job_id)
        return {"job": job.model_dump(), "logs": logs}

    @app.post("/api/jobs/{job_id}/abort")
    async def abort_job(job_id: str) -> dict[str, object]:
        job = await orchestrator.abort_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job.model_dump()

    @app.post("/api/auto/start")
    async def start_auto(cfg: AutoQueueConfig) -> dict[str, object]:
        st = await orchestrator.start_auto_loop(cfg)
        return st.model_dump()

    @app.post("/api/auto/stop")
    async def stop_auto() -> dict[str, object]:
        st = await orchestrator.stop_auto_loop()
        return st.model_dump()

    @app.get("/api/auto/status")
    async def auto_status() -> dict[str, object]:
        return orchestrator.auto_status().model_dump()

    # --- Diff-First Inventory ---
    @app.get("/api/inventory")
    async def list_inventory(
        transport: str | None = Query(default=None),
        diff_status: str | None = Query(default=None, description="Comma-separated: new,drifted,unchanged,missing"),
        posture: str | None = Query(default=None),
        limit: int = Query(default=300, ge=1, le=1000),
    ) -> dict[str, object]:
        diffs = [d.strip() for d in diff_status.split(",") if d.strip()] if diff_status else None
        assets = db.list_assets(transport=transport, diff_statuses=diffs, posture=posture, limit=limit)
        return {
            "count": len(assets),
            "assets": [a.model_dump() for a in assets],
        }

    # --- Reports ---
    @app.post("/api/reports/generate")
    async def generate_new_report(authorization_note_id: str | None = None) -> dict[str, object]:
        summary, _ = orchestrator.create_report(authorization_note_id)
        return summary.model_dump()

    @app.get("/api/reports")
    async def list_reports() -> list[dict[str, object]]:
        return [r.model_dump() for r in db.list_reports()]

    @app.get("/api/reports/{report_id}/json")
    async def get_report_json(report_id: str) -> JSONResponse:
        found = db.get_report(report_id)
        if found is None:
            raise HTTPException(status_code=404, detail="Report not found")
        summary, _ = found
        return JSONResponse(content=summary.model_dump())

    @app.get("/api/reports/{report_id}/html")
    async def get_report_html(report_id: str) -> HTMLResponse:
        found = db.get_report(report_id)
        if found is None:
            raise HTTPException(status_code=404, detail="Report not found")
        _, html_doc = found
        return HTMLResponse(content=html_doc)

    # --- WebSocket Stream ---
    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket) -> None:
        await hub.connect(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            await hub.disconnect(ws)
        except Exception:
            await hub.disconnect(ws)

    # Serve built Vite SPA when present
    dist_dir = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="frontend")

    return app


app = create_app()
