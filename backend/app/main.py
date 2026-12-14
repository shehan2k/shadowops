from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from app.agents.soc_graph import soc_graph

app = FastAPI(title="ShadowOps Ingestion Gateway")

class AlertPayload(BaseModel):
    alert_id: str
    source: str
    severity: str
    raw_event: dict

@app.get("/")
async def health_check():
    return {"status": "online", "service": "ShadowOps Ingestion Gateway"}

@app.post("/api/v1/ingest")
async def ingest_alert(alert: AlertPayload):
    try:
        final_state = await soc_graph.ainvoke({
            "alert_id": alert.alert_id,
            "source": alert.source,
            "severity": alert.severity,
            "raw_event": alert.raw_event,
            "triage": {},
            "containment_status": "none",
            "audit_events": [],
        })
        return {
            "alert_id": final_state["alert_id"],
            "triage": final_state["triage"],
            "containment_status": final_state["containment_status"],
            "audit_events": final_state["audit_events"],
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))