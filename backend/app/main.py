import asyncio
from pathlib import Path
import sys

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

from app.agents.soc_graph import soc_graph, worm_ledger  # noqa: E402

BLOCKED_IPS_PATH = Path(r"D:\shadowops\nginx\blocked_ips.inc")

app = FastAPI(title="ShadowOps Ingestion Gateway")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AlertPayload(BaseModel):
    alert_id: str
    source: str
    severity: str
    raw_event: dict


@app.get("/")
async def health_check():
    return {"status": "online", "service": "ShadowOps Ingestion Gateway"}


@app.get("/api/v1/ledger/verify")
async def verify_ledger():
    valid, errors = await asyncio.to_thread(worm_ledger.verify_chain)
    return {"valid": valid, "errors": errors}


@app.get("/api/v1/containment/blocked-ips")
async def get_blocked_ips():
    if not BLOCKED_IPS_PATH.exists():
        return {"blocked_ips": []}
    lines = BLOCKED_IPS_PATH.read_text(encoding="utf-8").splitlines()
    ips: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("deny ") and stripped.endswith(";"):
            ip = stripped[len("deny ") : -1].strip()
            if ip:
                ips.append(ip)
    return {"blocked_ips": ips}


@app.post("/api/v1/ingest")
async def ingest_alert(alert: AlertPayload):
    try:
        final_state = await soc_graph.ainvoke(
            {
                "alert_id": alert.alert_id,
                "source": alert.source,
                "severity": alert.severity,
                "raw_event": alert.raw_event,
                "sandbox_result": {},
                "rag_context": "",
                "triage": {},
                "containment_status": "none",
                "audit_events": [],
            }
        )
        return {
            "alert_id": final_state["alert_id"],
            "sandbox_result": final_state.get("sandbox_result", {}),
            "rag_context": final_state.get("rag_context", ""),
            "triage": final_state.get("triage", {}),
            "containment_status": final_state.get("containment_status", "none"),
            "audit_events": final_state.get("audit_events", []),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))