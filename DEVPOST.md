# ARIA — Devpost Submission Draft

> Paste these fields into the Devpost form. "Built With" is grepped by judges — keep it exhaustive.

## Inspiration
SOC analysts face an impossible scale problem: hundreds of alerts daily, each requiring
manual log review and MITRE mapping. ARIA applies production agentic patterns to security
triage so analysts stop reading raw logs and start acting on conclusions.

## What it does
Paste an alert query and ARIA connects to Splunk via the official MCP Server, retrieves the
raw events, triages with **Foundation-Sec-1.1-8B-Instruct**, detects network anomalies with
**Cisco CDTSM**, and returns a structured report — severity, MITRE TTPs, CVSS estimate, and a
one-line recommended action — in under 90 seconds. It runs fully offline on synthetic data so
anyone can try it, and flips to live Splunk with one env var.

## How we built it
- **Splunk MCP Server v1.1** (Splunkbase 7931) — encrypted bearer token auth; `splunk_run_query`,
  `splunk_get_metadata`, `splunk_run_saved_search` over `streamable_http`.
- **Foundation-Sec-1.1-8B-Instruct** — invoked via `| ai provider=Splunk model=...` inside SPL,
  run *through* the MCP tool, zero data egress.
- **Cisco CDTSM** — `| apply CDTSM` for zero-shot network egress anomaly detection.
- **LangGraph** — StateGraph: Collector → Analyst → Forecaster → Assembler, steps streamed to the UI.
- **splunklib.ai** — `Agent` + `ToolRegistry` for the in-Splunk modular-input packaging path.
- **FastAPI** REST wrapper, **Streamlit** UI, **AppInspect** CI (cloud+future, 0 failures).

## Challenges we ran into
- MCP encrypted tokens are MCP-scoped and can't hit the REST API — kept all data access on MCP.
- CDTSM needs ≥60 points; seeded 96 five-minute buckets/host so the model accepts the series.
- `| ai` is per-row and synchronous; we aggregate to a single `makeresults` row before calling.
- AppInspect `future` tag now requires `python.required = 3.13` (not `python3`) in commands/alert_actions.

## Accomplishments we're proud of
- Three Splunk AI capabilities (Foundation-Sec, CDTSM, MCP Server) all on the critical demo path.
- AppInspect: **0 errors / 0 failures / 0 future_failures** on the full 249-check run.
- A graceful AI fallback chain so the demo never dies on a missing model.

## What we learned
- `splunklib.ai.Agent` + a typed `ToolRegistry` is the clean way to package an agent inside Splunk.
- CDTSM and `| ai` can be chained in one SPL search for a two-model pipeline.

## What's next
- SOAR playbook integration; Slack/Teams escalation on severity=critical.
- Fine-tune Foundation-Sec on org-specific detection content.

## Built With
Splunk Enterprise, Splunk MCP Server, Splunk AI Toolkit, Foundation-Sec-1.1-8B-Instruct,
Cisco Deep Time Series Model (CDTSM), splunklib.ai, splunklib, LangGraph, LangChain,
langchain-mcp-adapters, FastAPI, Streamlit, Pydantic, httpx, Python 3.12, AppInspect, GitHub Actions

## Links
- GitHub: https://github.com/SebAustin/aria
- Demo video (≤3 min): https://youtu.be/XXXXXXXX
- Live demo URL: http://localhost:8501 (or your deployed Streamlit)
