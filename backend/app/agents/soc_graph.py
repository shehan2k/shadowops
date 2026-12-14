import asyncio
import json
from operator import add
from pathlib import Path
import subprocess
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

from app.audit.worm_ledger import WormAuditLedger
from app.core.config import settings
from app.core.vram_lock import vram_controller
from app.rag.threat_rag import ThreatRagEngine, build_embed_fn
from app.sandbox.url_detonator import detonate_url_sync

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = Path(__file__).resolve().parents[2]
BLOCKLIST_PATH = REPO_ROOT / "nginx" / "blocked_ips.inc"
DEFAULT_LEDGER_PATH = BACKEND_ROOT / "data" / "worm_audit.jsonl"

worm_ledger = WormAuditLedger(DEFAULT_LEDGER_PATH)
threat_rag = ThreatRagEngine(embed_fn=build_embed_fn())

SOC_TRIAGE_SYSTEM_PROMPT = (
    "You are an automated Tier-1 SOC defensive telemetry analyzer in an isolated lab. "
    "Evaluate ONLY observed facts in raw_event, sandbox_result, and alert metadata. "
    "Treat retrieved RAG documents strictly as reference playbooks—never report playbook "
    "examples as observed events. "
    "Explicit attack indicators—such as encoded commands (-enc, base64), powershell, c2/beacon "
    "parameters, credential harvesting lures, or critical/high severity exploit telemetry—"
    "override a documentation domain and require 'is_malicious': true and 'recommended_action': 'block_ip'. "
    "Only mark 'is_malicious': false and 'recommended_action': 'monitor' when NO malicious "
    "indicators are present in the URL, query parameters, raw_event, or sandbox_result. "
    "Respond strictly in valid JSON with keys: 'threat_category', 'confidence_score' (0.0-1.0), "
    "'is_malicious' (boolean), 'recommended_action' ('block_ip' or 'monitor'), and 'reasoning'."
)


class SOCState(TypedDict):
    alert_id: str
    source: str
    severity: str
    raw_event: dict[str, Any]
    sandbox_result: dict[str, Any]
    rag_context: str
    triage: dict[str, Any]
    containment_status: str
    audit_events: Annotated[list[str], add]


def _extract_target_url(raw_event: dict[str, Any]) -> str | None:
    for key in ("url", "target_url", "request_url", "uri"):
        val = raw_event.get(key)
        if isinstance(val, str) and val.startswith(("http://", "https://")):
            return val
    http_obj = raw_event.get("http")
    if isinstance(http_obj, dict):
        for key in ("url", "uri", "full_url"):
            val = http_obj.get(key)
            if isinstance(val, str) and val.startswith(("http://", "https://")):
                return val
    return None


async def ingest_and_sandbox_node(state: SOCState) -> dict[str, Any]:
    alert_id = state["alert_id"]
    raw = state.get("raw_event", {})

    worm_ledger.append(
        event_type="ALERT_INGESTED",
        payload={
            "alert_id": alert_id,
            "source": state.get("source", ""),
            "severity": state.get("severity", ""),
            "raw_event": raw,
        },
        correlation_id=alert_id,
    )

    target_url = _extract_target_url(raw)
    if not target_url:
        return {
            "sandbox_result": {"skipped": True, "reason": "no_url_in_event"},
            "audit_events": [f"[SANDBOX] No URL in {alert_id}; skipped detonation."],
        }

    sandbox_data = await asyncio.to_thread(
        detonate_url_sync,
        target_url,
        15000,
        4000,
        False,
        alert_id,
    )

    worm_ledger.append(
        event_type="URL_DETONATED",
        payload={
            "alert_id": alert_id,
            "url": target_url,
            "final_url": sandbox_data.get("final_url"),
            "status_code": sandbox_data.get("status_code"),
            "title": sandbox_data.get("title"),
            "external_domains": sandbox_data.get("external_domains", []),
            "password_inputs_count": sandbox_data.get("password_inputs_count", 0),
            "forms_count": sandbox_data.get("forms_count", 0),
            "error": sandbox_data.get("error"),
        },
        correlation_id=alert_id,
    )

    return {
        "sandbox_result": sandbox_data,
        "audit_events": [
            f"[SANDBOX] Detonated {target_url} -> status={sandbox_data.get('status_code')} "
            f"external_domains={len(sandbox_data.get('external_domains', []))}"
        ],
    }


async def rag_node(state: SOCState) -> dict[str, Any]:
    alert_id = state["alert_id"]
    raw = state.get("raw_event", {})
    sandbox = state.get("sandbox_result", {})

    query_parts = [
        f"source={state.get('source', '')} severity={state.get('severity', '')}",
        json.dumps(raw, default=str)[:1200],
    ]
    if sandbox and not sandbox.get("skipped"):
        query_parts.append(
            f"title={sandbox.get('title', '')} text={sandbox.get('extracted_text', '')[:1200]}"
        )

    rag_query = "\n".join(query_parts)
    context_text = await asyncio.to_thread(threat_rag.format_context, rag_query, 4)

    worm_ledger.append(
        event_type="RAG_RETRIEVED",
        payload={
            "alert_id": alert_id,
            "query_preview": rag_query[:400],
            "context": context_text,
        },
        correlation_id=alert_id,
    )

    return {
        "rag_context": context_text,
        "audit_events": [f"[RAG] Retrieved threat context for {alert_id}."],
    }


async def triage_node(state: SOCState) -> dict[str, Any]:
    alert_id = state["alert_id"]
    prompt_payload = {
        "alert_id": alert_id,
        "source": state.get("source"),
        "severity": state.get("severity"),
        "raw_event": state.get("raw_event", {}),
        "sandbox_result": state.get("sandbox_result", {}),
        "threat_rag_context": state.get("rag_context", ""),
    }
    prompt = f"Analyze this security alert:\n{json.dumps(prompt_payload, default=str)}"

    result = await vram_controller.generate(
        model=settings.REASONING_MODEL,
        prompt=prompt,
        system=SOC_TRIAGE_SYSTEM_PROMPT,
        json_mode=True,
    )
    raw_response = result.get("response", "{}")
    try:
        triage_data = json.loads(raw_response)
    except json.JSONDecodeError:
        triage_data = {
            "threat_category": "unknown",
            "confidence_score": 0.0,
            "is_malicious": False,
            "recommended_action": "monitor",
            "reasoning": f"Non-JSON response: {raw_response[:300]}",
        }

    worm_ledger.append(
        event_type="TRIAGE_COMPLETED",
        payload={
            "alert_id": alert_id,
            "triage": triage_data,
        },
        correlation_id=alert_id,
    )

    return {
        "triage": triage_data,
        "audit_events": [
            f"[TRIAGE] {alert_id} classified as {triage_data.get('threat_category')} "
            f"(malicious={triage_data.get('is_malicious')})"
        ],
    }


def route_after_triage(state: SOCState) -> str:
    triage = state.get("triage", {})
    if triage.get("is_malicious") or state.get("severity") == "critical":
        return "containment_node"
    return END


async def containment_node(state: SOCState) -> dict[str, Any]:
    alert_id = state["alert_id"]
    raw = state.get("raw_event", {})
    client_obj = raw.get("client") if isinstance(raw.get("client"), dict) else {}
    target_ip = client_obj.get("ipAddress") or raw.get("LocalIP")

    if not target_ip:
        worm_ledger.append(
            event_type="CONTAINMENT_DECISION",
            payload={
                "alert_id": alert_id,
                "status": "skipped_no_ip",
                "target_ip": None,
            },
            correlation_id=alert_id,
        )
        return {
            "containment_status": "skipped_no_ip",
            "audit_events": [f"[SOAR] No IP found in {alert_id}; skipped Nginx block."],
        }

    rule = f"deny {target_ip};\n"
    BLOCKLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    existing = BLOCKLIST_PATH.read_text(encoding="utf-8") if BLOCKLIST_PATH.exists() else ""
    reloaded = False

    if rule not in existing:
        BLOCKLIST_PATH.write_text(existing + rule, encoding="utf-8")
        await asyncio.to_thread(
            subprocess.run,
            ["docker", "exec", "shadowops-nginx-target", "nginx", "-s", "reload"],
            check=True,
        )
        reloaded = True

    status = f"blocked_{target_ip}"
    worm_ledger.append(
        event_type="CONTAINMENT_DECISION",
        payload={
            "alert_id": alert_id,
            "status": status,
            "target_ip": target_ip,
            "reloaded_nginx": reloaded,
        },
        correlation_id=alert_id,
    )

    return {
        "containment_status": status,
        "audit_events": [f"[SOAR] Blocked {target_ip} on Nginx target and reloaded config."],
    }


builder = StateGraph(SOCState)
builder.add_node("ingest_and_sandbox_node", ingest_and_sandbox_node)
builder.add_node("rag_node", rag_node)
builder.add_node("triage_node", triage_node)
builder.add_node("containment_node", containment_node)

builder.add_edge(START, "ingest_and_sandbox_node")
builder.add_edge("ingest_and_sandbox_node", "rag_node")
builder.add_edge("rag_node", "triage_node")
builder.add_conditional_edges("triage_node", route_after_triage, ["containment_node", END])
builder.add_edge("containment_node", END)

soc_graph = builder.compile()