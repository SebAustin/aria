"""Offline stand-ins for the three Splunk MCP tools used by ARIA.

Each :class:`MockTool` mimics the part of the LangChain ``BaseTool`` surface that
the ARIA nodes rely on: a ``.name`` attribute and an awaitable ``.ainvoke(dict)``.
The returned shape matches the live MCP tools (``{"results": [...]}``) so the
graph nodes are mode-agnostic.

Query routing (by SPL content):
  * contains ``apply CDTSM``  → CDTSM anomaly simulation over ``net_traffic.csv``
  * contains ``| ai``         → Foundation-Sec triage simulation (Python LLM/heuristic)
  * otherwise                 → row search over ``notable_events.csv``
"""
from __future__ import annotations

import csv
import json
import os
import re

from config import demo_data_dir
from llm import coerce_triage, python_fallback_triage


def _load_csv(name: str) -> list[dict]:
    path = os.path.join(demo_data_dir(), name)
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _extract_eq(query: str, field: str) -> str | None:
    """Pull a `field="value"` or `field=value` literal out of an SPL string."""
    m = re.search(rf'{field}\s*=\s*"([^"]*)"', query) or re.search(
        rf"{field}\s*=\s*(\S+)", query
    )
    return m.group(1) if m else None


class MockTool:
    def __init__(self, name: str, fn):
        self.name = name
        self._fn = fn

    async def ainvoke(self, args: dict):
        return self._fn(args or {})

    # some langchain call-sites use .invoke; provide it for parity
    def invoke(self, args: dict):
        return self._fn(args or {})


# ── splunk_run_query ─────────────────────────────────────────────────────────
def _run_query(args: dict) -> dict:
    query = args.get("query", "")

    if "apply cdtsm" in query.lower() or "apply CDTSM" in query:
        return _cdtsm(query)
    if "| ai" in query.lower():
        return _ai(query)
    return _search_notables(query)


def _search_notables(query: str) -> dict:
    rows = _load_csv("notable_events.csv")
    if not rows:
        return {"results": []}

    sid = _extract_eq(query, "sid")
    sig = _extract_eq(query, "signature") or _extract_eq(query, "sig")
    src = _extract_eq(query, "src_ip")

    def matches(r: dict) -> bool:
        if sid and r.get("sid") != sid:
            return False
        if sig and sig.lower() not in str(r.get("signature", "")).lower():
            return False
        if src and r.get("src_ip") != src:
            return False
        return True

    selected = [r for r in rows if matches(r)] or rows
    # honour a trailing `| head N`
    head = re.search(r"\|\s*head\s+(\d+)", query)
    limit = int(head.group(1)) if head else 20
    # newest first (sid is monotonic in the demo data)
    selected = sorted(selected, key=lambda r: r.get("_time", ""), reverse=True)
    return {"results": selected[:limit]}


def _ai(query: str) -> dict:
    """Simulate `| makeresults | eval ... | ai ...` by triaging the inlined event."""
    event = {
        "signature": _extract_eq(query, "signature") or "unknown",
        "user": _extract_eq(query, "user") or "unknown",
        "src_ip": _extract_eq(query, "src_ip") or "0.0.0.0",
        "risk_score": _extract_eq(query, "risk_score") or "0",
        "_raw": _extract_eq(query, "_raw") or "",
    }
    triage, _path = python_fallback_triage(event)
    return {"results": [{"ai_result": json.dumps(triage)}]}


def _cdtsm(query: str) -> dict:
    """Deterministic CDTSM stand-in: flag anomaly from the synthetic series.

    The demo ``net_traffic.csv`` carries a precomputed ``is_anomaly`` column for a
    handful of hosts so the offline path produces a stable, demoable result.
    """
    rows = _load_csv("net_traffic.csv")
    src = _extract_eq(query, "src_ip")
    series = [r for r in rows if (not src or r.get("src_ip") == src)]
    if not series:
        return {"results": [{"anomaly_detected": "0"}]}

    flagged = [r for r in series if str(r.get("is_anomaly", "0")) == "1"]
    detected = 1 if flagged else 0
    peak = max((float(r.get("bytes_out", 0) or 0) for r in series), default=0.0)
    baseline = (
        sum(float(r.get("bytes_out", 0) or 0) for r in series) / len(series)
        if series
        else 0.0
    )
    return {
        "results": [
            {
                "anomaly_detected": str(detected),
                "peak_bytes": f"{peak:.0f}",
                "baseline_bytes": f"{baseline:.0f}",
                "anomalous_buckets": str(len(flagged)),
            }
        ]
    }


# ── splunk_get_metadata ──────────────────────────────────────────────────────
def _get_metadata(args: dict) -> dict:
    index = args.get("index", "notable")
    rows = _load_csv("notable_events.csv") if index == "notable" else _load_csv(
        "net_traffic.csv"
    )
    sourcetypes = sorted({r.get("sourcetype", "stash") for r in rows if r})
    return {
        "results": [{"sourcetype": st, "totalCount": str(
            sum(1 for r in rows if r.get("sourcetype", "stash") == st)
        )} for st in sourcetypes]
    }


# ── splunk_run_saved_search ──────────────────────────────────────────────────
def _run_saved_search(args: dict) -> dict:
    name = args.get("name", "")
    if "cdtsm" in name.lower() or "anomaly" in name.lower():
        return _cdtsm("index=net_traffic | apply CDTSM bytes")
    return _search_notables("search index=notable | head 10")


def get_mock_tools() -> list[MockTool]:
    return [
        MockTool("splunk_run_query", _run_query),
        MockTool("splunk_get_metadata", _get_metadata),
        MockTool("splunk_run_saved_search", _run_saved_search),
    ]
