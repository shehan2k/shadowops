import json
import subprocess
from pathlib import Path
from operator import add
from typing import Annotated, TypedDict
from langgraph.graph import StateGraph, START, END
from app.core.vram_lock import vram_controller
from app.core.config import settings

BLOCKLIST_PATH = Path("../nginx/blocked_ips.inc")

SOC_TRIAGE_SYSTEM_PROMPT = (
    "You are an automated Tier-1 SOC defensive telemetry analyzer in an isolated lab. "
    "Evaluate the alert carefully. If impossible travel, encoded PowerShell, or credential "
    "abuse is present, set 'is_malicious' to true and 'recommended_action' to 'block_ip'. "
    "Respond strictly in valid JSON with keys: 'threat_category', 'confidence_score' (0.0-1.0), "
    "'is_malicious' (boolean), 'recommended_action' ('block_ip' or 'monitor'), and 'reasoning'."
)

class SOCState(TypedDict):
    alert_id: str
    source: str
    severity: str
    raw_event: dict
    triage: dict
    containment_status: str
    audit_events: Annotated[list[str], add]

async def triage_node(state: SOCState) -> dict:
    prompt = f"Analyze this security alert:\n{json.dumps(state['raw_event'])}"
    result = await vram_controller.generate(
        model=settings.REASONING_MODEL,
        prompt=prompt,
        system=SOC_TRIAGE_SYSTEM_PROMPT,
        json_mode=True,
    )
    triage_data = json.loads(result.get("response", "{}"))
    return {
        "triage": triage_data,
        "audit_events": [f"[TRIAGE] {state['alert_id']} classified as {triage_data.get('threat_category')} (malicious={triage_data.get('is_malicious')})"],
    }

def route_after_triage(state: SOCState) -> str:
    triage = state.get("triage", {})
    if triage.get("is_malicious") or state.get("severity") == "critical":
        return "containment_node"
    return END

async def containment_node(state: SOCState) -> dict:
    raw = state["raw_event"]
    target_ip = raw.get("client", {}).get("ipAddress") or raw.get("LocalIP")
    if not target_ip:
        return {
            "containment_status": "skipped_no_ip",
            "audit_events": [f"[SOAR] No IP found in {state['alert_id']}; skipped Nginx block."],
        }

    # Append deny rule to Nginx blocklist and reload container
    rule = f"deny {target_ip};\n"
    existing = BLOCKLIST_PATH.read_text() if BLOCKLIST_PATH.exists() else ""
    if rule not in existing:
        BLOCKLIST_PATH.write_text(existing + rule)
        subprocess.run(
            ["docker", "exec", "shadowops-nginx-target", "nginx", "-s", "reload"],
            check=True,
        )

    return {
        "containment_status": f"blocked_{target_ip}",
        "audit_events": [f"[SOAR] Blocked {target_ip} on Nginx target and reloaded config."],
    }

builder = StateGraph(SOCState)
builder.add_node("triage_node", triage_node)
builder.add_node("containment_node", containment_node)

builder.add_edge(START, "triage_node")
builder.add_conditional_edges("triage_node", route_after_triage, ["containment_node", END])
builder.add_edge("containment_node", END)

soc_graph = builder.compile()