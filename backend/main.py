"""FastAPI backend: REST API, WebSocket live logs, and static frontend hosting."""

from __future__ import annotations

import asyncio
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import yaml
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.core.runner import execute_case, load_cases, resolve_ip_version
from backend.db import ResultDB

CONFIG_PATH = ROOT_DIR / "config.yaml"
with CONFIG_PATH.open("r", encoding="utf-8") as _fh:
    CONFIG: Dict[str, Any] = yaml.safe_load(_fh) or {}

CASES_DIR = ROOT_DIR / CONFIG.get("paths", {}).get("cases_dir", "backend/cases")
REPORTS_DIR = ROOT_DIR / CONFIG.get("paths", {}).get("reports_dir", "backend/reports")
DB_PATH = ROOT_DIR / CONFIG.get("paths", {}).get("db_path", "backend/reports/twamp_autotest.db")
FRONTEND_DIST = ROOT_DIR / CONFIG.get("paths", {}).get("frontend_dist", "frontend/dist")

REPORTS_DIR.mkdir(parents=True, exist_ok=True)
db = ResultDB(DB_PATH)

app = FastAPI(title="TWAMP / TWAMP Light Autotest API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class LogHub:
    """Broadcasts execution logs and progress events to WebSocket subscribers."""

    def __init__(self) -> None:
        self._clients: Dict[str, Set[WebSocket]] = {}
        self._history: Dict[str, List[Dict[str, Any]]] = {}

    async def connect(self, run_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.setdefault(run_id, set()).add(ws)
        for msg in self._history.get(run_id, []):
            await ws.send_json(msg)

    def disconnect(self, run_id: str, ws: WebSocket) -> None:
        conns = self._clients.get(run_id)
        if conns:
            conns.discard(ws)

    async def broadcast(self, run_id: str, message: Dict[str, Any]) -> None:
        self._history.setdefault(run_id, []).append(message)
        dead: List[WebSocket] = []
        for ws in list(self._clients.get(run_id, set())):
            try:
                await ws.send_json(message)
            except Exception:  # noqa: BLE001
                dead.append(ws)
        for ws in dead:
            self.disconnect(run_id, ws)


hub = LogHub()


class CreateRunRequest(BaseModel):
    target_ip: str = Field(..., description="Target TWAMP responder IPv4/IPv6")
    ip_version: str = Field("auto", description="auto | ipv4 | ipv6")
    control_port: int = Field(862, description="TWAMP-Control TCP port")
    light_port: int = Field(862, description="TWAMP Light UDP port")
    iface: str = Field("eth0", description="Capture interface name")
    timeout_ms: int = Field(3000, description="Timeout per step in ms")
    enable_scapy: bool = Field(True, description="Enable Scapy IP layer crafting")
    capture_enabled: bool = Field(True, description="Enable tcpdump PCAP capture")
    case_ids: List[str] = Field(default_factory=list, description="Selected case IDs (empty = all)")


def _build_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_level: Dict[str, Dict[str, int]] = {}
    by_suite: Dict[str, Dict[str, int]] = {}
    for r in results:
        lv = r.get("level") or "UNKNOWN"
        su = r.get("suite") or "UNKNOWN"
        st = r.get("status", "error")
        by_level.setdefault(lv, {"total": 0, "passed": 0, "failed": 0, "error": 0})
        by_level[lv]["total"] += 1
        by_level[lv][st] = by_level[lv].get(st, 0) + 1
        by_suite.setdefault(su, {"total": 0, "passed": 0, "failed": 0, "error": 0})
        by_suite[su]["total"] += 1
        by_suite[su][st] = by_suite[su].get(st, 0) + 1
    return {"by_level": by_level, "by_suite": by_suite}


@app.get("/api/config")
async def get_default_config() -> Dict[str, Any]:
    return CONFIG


@app.get("/api/cases")
async def list_cases(
    suite: Optional[str] = Query(None),
    level: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
) -> Dict[str, Any]:
    cases = load_cases(CASES_DIR, suite=suite, level=level, protocol=protocol)
    cleaned = []
    for c in cases:
        item = {k: v for k, v in c.items() if not k.startswith("_")}
        cleaned.append(item)
    return {"total": len(cleaned), "cases": cleaned}


@app.post("/api/runs")
async def create_run(req: CreateRunRequest) -> Dict[str, Any]:
    try:
        eff_ip_ver = resolve_ip_version(req.target_ip, req.ip_version)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {exc}") from exc

    selected = load_cases(CASES_DIR, case_ids=req.case_ids or None)
    if not selected:
        raise HTTPException(status_code=400, detail="No matching test cases selected.")

    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.create_run(
        run_id=run_id,
        target_ip=req.target_ip,
        ip_version=eff_ip_ver,
        control_port=req.control_port,
        light_port=req.light_port,
        iface=req.iface,
        started_at=started_at,
        total_cases=len(selected),
        config=req.model_dump(),
    )

    loop = asyncio.get_running_loop()

    def _emit_sync(msg: Dict[str, Any]) -> None:
        asyncio.run_coroutine_threadsafe(hub.broadcast(run_id, msg), loop)

    async def _run_job() -> None:
        results: List[Dict[str, Any]] = []
        total = len(selected)
        await hub.broadcast(
            run_id,
            {"type": "run_start", "run_id": run_id, "total": total, "target_ip": req.target_ip},
        )
        for idx, case in enumerate(selected, start=1):
            await hub.broadcast(
                run_id,
                {
                    "type": "progress",
                    "run_id": run_id,
                    "current": idx,
                    "total": total,
                    "case_id": case["case_id"],
                },
            )
            res = await asyncio.to_thread(
                execute_case,
                case=case,
                run_id=run_id,
                target_ip=req.target_ip,
                control_port=req.control_port,
                light_port=req.light_port,
                iface=req.iface,
                ip_version=eff_ip_ver,
                timeout_ms=req.timeout_ms,
                enable_scapy=req.enable_scapy,
                capture_enabled=req.capture_enabled,
                reports_dir=REPORTS_DIR,
                log_cb=_emit_sync,
            )
            results.append(res)
            db.save_case_result(run_id, res)
            await hub.broadcast(
                run_id,
                {
                    "type": "case_done",
                    "run_id": run_id,
                    "case_id": res["case_id"],
                    "status": res["status"],
                    "duration_ms": res["duration_ms"],
                },
            )

        passed = sum(1 for r in results if r["status"] == "passed")
        failed = sum(1 for r in results if r["status"] == "failed")
        errors = sum(1 for r in results if r["status"] == "error")
        summary = _build_summary(results)
        finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db.finalize_run(run_id, "completed", finished_at, total, passed, failed, errors, summary)
        await hub.broadcast(
            run_id,
            {
                "type": "run_done",
                "run_id": run_id,
                "total": total,
                "passed": passed,
                "failed": failed,
                "error": errors,
            },
        )

    asyncio.create_task(_run_job())
    return {"run_id": run_id, "status": "running", "total_cases": len(selected)}


@app.get("/api/runs")
async def list_runs(limit: int = Query(50, ge=1, le=500)) -> Dict[str, Any]:
    runs = db.list_runs(limit=limit)
    return {"total": len(runs), "runs": runs}


@app.get("/api/runs/{run_id}")
async def get_run(run_id: str) -> Dict[str, Any]:
    data = db.get_run(run_id)
    if not data:
        raise HTTPException(status_code=404, detail=f"Run {run_id!r} not found.")
    return data


@app.get("/api/runs/{run_id}/pcap/{case_id}")
async def download_pcap(run_id: str, case_id: str) -> FileResponse:
    pcap_path = REPORTS_DIR / f"{run_id}_{case_id}.pcap"
    if not pcap_path.exists():
        raise HTTPException(status_code=404, detail=f"PCAP file not found: {pcap_path.name}")
    return FileResponse(
        path=str(pcap_path),
        media_type="application/vnd.tcpdump.pcap",
        filename=pcap_path.name,
    )


@app.websocket("/ws/logs/{run_id}")
async def ws_logs(websocket: WebSocket, run_id: str) -> None:
    await hub.connect(run_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(run_id, websocket)


# Serve built Vue 3 frontend static files when present (offline deployment)
if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str) -> FileResponse:
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST / "index.html"))


if __name__ == "__main__":
    import uvicorn

    srv_cfg = CONFIG.get("server", {})
    uvicorn.run(
        "backend.main:app",
        host=srv_cfg.get("host", "0.0.0.0"),
        port=int(srv_cfg.get("port", 8000)),
        reload=False,
    )
