"""Pydantic + TypedDict models shared across the ARIA agent graph and API."""
from __future__ import annotations

from typing import Any, Literal, TypedDict

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "unknown"]


# ── LangGraph mutable state ──────────────────────────────────────────────────
class IncidentState(TypedDict, total=False):
    """State threaded through Collector → Analyst → Forecaster → Assembler."""

    alert_query: str          # SPL that fetches the triggering event
    raw_events: list[dict]    # collected from Splunk (via MCP) or mock
    metadata: dict            # sourcetypes / index metadata
    triage_json: dict         # Foundation-Sec (or fallback) output
    anomaly_flag: bool        # from CDTSM
    anomaly_detail: dict      # supporting numbers for the forecast
    report: dict              # final structured IncidentReport
    steps: list[dict]         # human-visible reasoning trace (for the UI)


# ── API request / response ───────────────────────────────────────────────────
class InvestigateRequest(BaseModel):
    alert_query: str = Field(
        default=(
            "search index=notable earliest=-24h | head 1 "
            "| table _time, signature, user, src_ip, risk_score, _raw"
        ),
        description="SPL query that returns the single alert to investigate.",
    )


class TriageResult(BaseModel):
    severity: Severity = "unknown"
    mitre_techniques: list[str] = Field(default_factory=list)
    cvss_estimate: float = 0.0
    rationale: str = ""
    next_action: str = "Manual review required"


class AgentStep(BaseModel):
    """One visible node execution, surfaced to the UI for explainability."""

    node: str
    title: str
    status: Literal["ok", "warn", "error"] = "ok"
    detail: str = ""
    elapsed_ms: int = 0
    payload: dict[str, Any] = Field(default_factory=dict)


class IncidentReport(BaseModel):
    generated_at: str
    severity: Severity = "unknown"
    mitre_ttps: list[str] = Field(default_factory=list)
    cvss: float = 0.0
    rationale: str = ""
    next_action: str = "Manual review required"
    network_anomaly: bool = False
    anomaly_detail: dict[str, Any] = Field(default_factory=dict)
    raw_events_analysed: int = 0
    source_mode: Literal["live", "mock"] = "mock"
    llm_path: str = "heuristic"          # which Analyst path produced the triage
    steps: list[AgentStep] = Field(default_factory=list)


def empty_state(alert_query: str) -> IncidentState:
    return IncidentState(
        alert_query=alert_query,
        raw_events=[],
        metadata={},
        triage_json={},
        anomaly_flag=False,
        anomaly_detail={},
        report={},
        steps=[],
    )
