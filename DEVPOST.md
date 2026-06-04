# ARIA — Devpost Submission Draft

> Paste these fields into the Devpost form. "Built With" is grepped by judges — keep it exhaustive.

## Project name
**ARIA** — Autonomous Reconnaissance & Incident Analyst

**Tagline / elevator pitch:**
> The autonomous SOC analyst that triages Splunk alerts in 90 seconds — without a human reading a single raw log.

## Logo / media
- Thumbnail (square): `assets/logo.png` (512×512) — `https://raw.githubusercontent.com/SebAustin/aria/main/assets/logo.png`
- Header (banner): `assets/logo_banner.png` (1500×500) — `https://raw.githubusercontent.com/SebAustin/aria/main/assets/logo_banner.png`

## Vision (short — 245 chars, for the Devpost tagline/vision field)
SOC teams drown in 500 alerts a day, ~45 min each. ARIA is a tireless AI analyst inside Splunk that reads the logs so humans don't have to, turning raw alerts into a decision (severity, MITRE TTPs, action) in 90 seconds with its reasoning shown.

## Vision (long — for the writeup body, no length limit)
SOC teams are drowning — 500 alerts a day, ~45 minutes each, most never investigated. ARIA's
vision is a tireless Tier-1 analyst that lives inside your SIEM: it reads the logs so humans don't
have to. By chaining Splunk's MCP Server, Foundation-Sec, and Cisco CDTSM into a transparent agent
graph, ARIA turns raw notable events into a decision — severity, MITRE TTPs, and a recommended
action — in 90 seconds, with its reasoning visible at every step. The goal isn't to replace
analysts; it's to give every alert the attention only the top 5% get today.

## Categories / tags
- ✅ **Artificial Intelligence / Machine Learning** — core (Foundation-Sec LLM + CDTSM time-series ML in an agentic loop)
- ✅ **Cybersecurity / Enterprise** — SOC / SecOps triage tool
- ❌ **Web3 / Blockchain** — N/A; ARIA contains no blockchain, crypto, or decentralization. Do not tag.

## Is it an AI agent?
**Yes.** ARIA is a LangGraph `StateGraph` agent with four nodes (Collect → Analyse → Forecast →
Assemble). It autonomously calls tools over the Splunk MCP Server (`splunk_run_query`,
`splunk_get_metadata`, `splunk_run_saved_search`), reasons with Foundation-Sec, acts on its
findings, and streams its intermediate reasoning steps to the UI. The in-Splunk path uses
`splunklib.ai.Agent` with a `ToolRegistry`. It is a genuine multi-step agent, not a single prompt call.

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
