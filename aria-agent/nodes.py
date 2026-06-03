"""LangGraph node factories: Collector → Analyst → Forecaster → Assembler.

Every node appends a structured entry to ``state['steps']`` so the UI can render
ARIA's reasoning as it happens — this is the "agent's reasoning steps are visible"
design requirement, not an afterthought.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from config import settings
from llm import coerce_triage, python_fallback_triage
from prompts import TRIAGE_PROMPT


def _now_ms() -> float:
    return time.monotonic() * 1000.0


def _step(state: dict, node: str, title: str, started: float, *,
          status: str = "ok", detail: str = "", payload: dict | None = None) -> list:
    steps = list(state.get("steps", []))
    steps.append(
        {
            "node": node,
            "title": title,
            "status": status,
            "detail": detail,
            "elapsed_ms": int(_now_ms() - started),
            "payload": payload or {},
        }
    )
    return steps


def _find(tools: list, name: str):
    for t in tools:
        if getattr(t, "name", None) == name:
            return t
    raise KeyError(f"MCP tool '{name}' not available")


async def _ainvoke(tool, args: dict) -> dict:
    """Call a tool's ainvoke and coerce its result to a dict with 'results'."""
    result = await tool.ainvoke(args)
    if isinstance(result, dict):
        return result
    if isinstance(result, str):
        try:
            parsed = json.loads(result)
            return parsed if isinstance(parsed, dict) else {"results": parsed}
        except json.JSONDecodeError:
            return {"results": [], "raw_text": result}
    if isinstance(result, list):
        return {"results": result}
    return {"results": []}


# ── Collector ────────────────────────────────────────────────────────────────
def make_collect_node(tools: list):
    run_query = _find(tools, "splunk_run_query")
    try:
        get_meta = _find(tools, "splunk_get_metadata")
    except KeyError:
        get_meta = None

    async def collect_node(state: dict) -> dict:
        started = _now_ms()
        result = await _ainvoke(run_query, {
            "query": state["alert_query"],
            "earliest_time": "-24h",
            "latest_time": "now",
        })
        events = result.get("results", [])[:20]

        metadata = {}
        if get_meta is not None:
            try:
                meta = await _ainvoke(get_meta, {
                    "index": "notable",
                    "info": "sourcetypes",
                    "earliest_time": "-24h",
                })
                metadata = {"sourcetypes": meta.get("results", [])}
            except Exception:
                metadata = {}

        detail = (
            f"Retrieved {len(events)} event(s) from Splunk via MCP "
            f"(splunk_run_query)."
            if events
            else "No matching events found for the supplied alert query."
        )
        steps = _step(state, "collect", "Collect — pull events via Splunk MCP", started,
                      status="ok" if events else "warn", detail=detail,
                      payload={"event_count": len(events),
                               "first_signature": (events[0].get("signature") if events else None)})
        return {**state, "raw_events": events, "metadata": metadata, "steps": steps}

    return collect_node


# ── Analyst ──────────────────────────────────────────────────────────────────
def _spl_escape(value: str) -> str:
    return str(value).replace('"', "'").replace("\n", " ").replace("\\", "/")


def _build_ai_spl(event: dict, provider: str, model: str) -> str:
    prompt = TRIAGE_PROMPT.format(
        signature=_spl_escape(event.get("signature", "unknown")),
        user=_spl_escape(event.get("user", "unknown")),
        src_ip=_spl_escape(event.get("src_ip", "0.0.0.0")),
        risk_score=_spl_escape(event.get("risk_score", "0")),
        raw=_spl_escape(str(event.get("_raw", ""))[:500]),
    )
    return (
        f'| makeresults '
        f'| eval signature="{_spl_escape(event.get("signature", "unknown"))}", '
        f'user="{_spl_escape(event.get("user", "unknown"))}", '
        f'src_ip="{_spl_escape(event.get("src_ip", "0.0.0.0"))}", '
        f'risk_score="{_spl_escape(event.get("risk_score", "0"))}" '
        f'| ai prompt="{prompt}" provider={provider} model={model}'
    )


def make_analyse_node(tools: list):
    run_query = _find(tools, "splunk_run_query")

    async def analyse_node(state: dict) -> dict:
        started = _now_ms()
        events = state.get("raw_events", [])
        event = events[0] if events else {}

        triage: dict = {}
        llm_path = "heuristic"

        # Attempt the SPL `| ai` path first (Foundation-Sec, then AITK OpenAI).
        provider_chain = []
        if settings.llm_provider:
            provider_chain.append((settings.llm_provider, settings.splunk_model))
        if settings.llm_provider != "OpenAI":
            provider_chain.append(("OpenAI", settings.openai_model))

        for provider, model in provider_chain:
            try:
                spl = _build_ai_spl(event, provider, model)
                result = await _ainvoke(run_query, {"query": spl})
                rows = result.get("results", [])
                ai_text = rows[0].get("ai_result", "") if rows else ""
                parsed = coerce_triage(ai_text)
                if parsed.get("severity") not in (None, "unknown") or parsed.get("rationale"):
                    triage = parsed
                    llm_path = f"spl-ai:{provider}:{model}"
                    break
            except Exception:
                continue

        # Python-side fallback (OpenAI / Anthropic / heuristic).
        if not triage:
            triage, llm_path = python_fallback_triage(event)

        detail = (
            f"Triaged as {triage.get('severity', 'unknown').upper()} "
            f"(CVSS {triage.get('cvss_estimate', 0)}) via {llm_path}. "
            f"TTPs: {', '.join(triage.get('mitre_techniques', [])) or 'none'}."
        )
        steps = _step(state, "analyse",
                      "Analyse — triage with Foundation-Sec (| ai)", started,
                      detail=detail,
                      payload={"llm_path": llm_path,
                               "severity": triage.get("severity"),
                               "ttps": triage.get("mitre_techniques", [])})
        return {**state, "triage_json": triage, "steps": steps,
                "report": {**state.get("report", {}), "llm_path": llm_path}}

    return analyse_node


# ── Forecaster ───────────────────────────────────────────────────────────────
def make_forecast_node(tools: list):
    run_query = _find(tools, "splunk_run_query")

    async def forecast_node(state: dict) -> dict:
        started = _now_ms()
        event = (state.get("raw_events") or [{}])[0]
        src = event.get("src_ip", "*")
        spl = (
            f'index=net_traffic src_ip="{src}" earliest=-8h@m latest=now '
            f'| timechart span=5m sum(bytes_out) as bytes '
            f'| apply CDTSM bytes forecast_k=12 holdback=12 conf_interval=95 show_input=true '
            f'| where _time > relative_time(now(), "-1h@m") '
            f'| eval is_anomaly=if(bytes > upper95 OR bytes < lower95, 1, 0) '
            f'| stats max(is_anomaly) as anomaly_detected '
            f'max(bytes) as peak_bytes avg(bytes) as baseline_bytes'
        )
        anomaly = False
        detail_payload: dict = {}
        try:
            result = await _ainvoke(run_query, {
                "query": spl, "earliest_time": "-8h", "latest_time": "now",
            })
            rows = result.get("results", [])
            if rows:
                row = rows[0]
                anomaly = bool(int(float(row.get("anomaly_detected", 0) or 0)))
                detail_payload = {
                    "peak_bytes": row.get("peak_bytes"),
                    "baseline_bytes": row.get("baseline_bytes"),
                    "anomalous_buckets": row.get("anomalous_buckets"),
                }
        except Exception as exc:
            detail = f"CDTSM forecast skipped ({exc.__class__.__name__}); defaulting to no anomaly."
            steps = _step(state, "forecast",
                          "Forecast — network anomaly via CDTSM", started,
                          status="warn", detail=detail)
            return {**state, "anomaly_flag": False, "anomaly_detail": {}, "steps": steps}

        detail = (
            "Network egress anomaly DETECTED on src_ip "
            f"{src} (peak {detail_payload.get('peak_bytes', '?')} bytes vs "
            f"baseline {detail_payload.get('baseline_bytes', '?')})."
            if anomaly
            else f"No network anomaly for src_ip {src} (CDTSM within 95% interval)."
        )
        steps = _step(state, "forecast",
                      "Forecast — network anomaly via CDTSM", started,
                      status="warn" if anomaly else "ok",
                      detail=detail, payload=detail_payload)
        return {**state, "anomaly_flag": anomaly,
                "anomaly_detail": detail_payload, "steps": steps}

    return forecast_node


# ── Assembler ────────────────────────────────────────────────────────────────
def make_assemble_node(source_mode: str):
    def assemble_report(state: dict) -> dict:
        started = _now_ms()
        t = state.get("triage_json", {})
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "severity": t.get("severity", "unknown"),
            "mitre_ttps": t.get("mitre_techniques", []),
            "cvss": float(t.get("cvss_estimate", 0.0) or 0.0),
            "rationale": t.get("rationale", ""),
            "next_action": t.get("next_action", "Manual review required"),
            "network_anomaly": bool(state.get("anomaly_flag", False)),
            "anomaly_detail": state.get("anomaly_detail", {}),
            "raw_events_analysed": len(state.get("raw_events", [])),
            "source_mode": source_mode,
            "llm_path": state.get("report", {}).get("llm_path", "heuristic"),
        }
        steps = _step(state, "assemble", "Assemble — structured incident report",
                      started, detail="Compiled final IncidentReport.")
        report["steps"] = steps
        return {**state, "report": report, "steps": steps}

    return assemble_report
