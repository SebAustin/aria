"""ARIA agent service — FastAPI wrapper around the LangGraph investigation graph.

Endpoints:
  GET  /health        liveness + current mode
  GET  /sample-alerts a few ready-to-investigate SPL queries from the demo data
  POST /investigate   run the Collector→Analyst→Forecaster→Assembler graph
"""
from __future__ import annotations

import csv
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import demo_data_dir, settings
from graph import build_graph
from models import InvestigateRequest, empty_state
from tools_provider import acquire_tools

app = FastAPI(title="ARIA — Splunk Agentic SOC Analyst", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "agent": "ARIA v1.0.0",
        "mode": "mock" if settings.use_mock else "live",
        "llm_provider": settings.llm_provider,
    }


@app.get("/sample-alerts")
def sample_alerts():
    """Surface a handful of distinct signatures from the demo notables."""
    path = os.path.join(demo_data_dir(), "notable_events.csv")
    seen, out = set(), []
    if os.path.exists(path):
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                sig = row.get("signature", "")
                if sig and sig not in seen:
                    seen.add(sig)
                    out.append({
                        "signature": sig,
                        "sid": row.get("sid", ""),
                        "query": (
                            f'search index=notable sid={row.get("sid", "")} '
                            f'| head 1 | table _time, signature, user, src_ip, '
                            f'risk_score, _raw'
                        ),
                    })
    return {"alerts": out[:8]}


@app.post("/investigate")
async def investigate(req: InvestigateRequest):
    async with acquire_tools() as (tools, source_mode):
        graph = build_graph(tools, source_mode=source_mode)
        final = await graph.ainvoke(empty_state(req.alert_query))
    return final["report"]


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=settings.api_host, port=settings.api_port, reload=False)
