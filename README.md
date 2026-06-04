<p align="center"><img src="assets/logo_banner.png" alt="ARIA — Autonomous Reconnaissance & Incident Analyst" width="100%"></p>

# 🛡️ ARIA — Autonomous Reconnaissance & Incident Analyst

[![AppInspect](https://github.com/SebAustin/aria/actions/workflows/appinspect.yml/badge.svg)](https://github.com/SebAustin/aria/actions/workflows/appinspect.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org)

> **Your SOC team gets 500 alerts a day. Average triage time: 45 minutes per alert.
> ARIA reduces that to 90 seconds — without a human reading a single raw log.**

ARIA is a **LangGraph-orchestrated autonomous SOC investigation agent** built for the
Splunk Agentic Ops Hackathon. Paste an alert, and ARIA connects to Splunk through the
official **MCP Server**, retrieves the raw events, triages them with
**Foundation-Sec-1.1-8B-Instruct** via `| ai`, forecasts network anomalies with
**Cisco CDTSM**, and returns a structured incident report — severity, MITRE ATT&CK TTPs,
CVSS estimate, and a recommended action.

![ARIA architecture](architecture_diagram.png)

---

## ✨ What makes it different

| | |
|---|---|
| **Live agent graph, not a batch notebook** | A real LangGraph `StateGraph` (Collect → Analyse → Forecast → Assemble) whose reasoning steps stream to the UI. |
| **Three Splunk AI capabilities on the critical path** | Splunk **MCP Server** (tool access), **Foundation-Sec** (`\| ai`), and **CDTSM** (`\| apply CDTSM`) — each is load-bearing, not bolted on. |
| **Runs with zero Splunk** | A built-in mock layer serves the same tool surface over synthetic BOTS-style data, so judges can run the full demo offline. Flip `ARIA_USE_MOCK=false` for live Splunk. |
| **Graceful AI fallback chain** | `\| ai provider=Splunk` → `\| ai provider=OpenAI` → direct Python LLM → deterministic heuristic. The demo never dies on a missing model. |

---

## 🚀 Quickstart (offline, ≤5 commands)

No Splunk required — runs against synthetic data in `aria-agent/demo_data/`.

```bash
git clone https://github.com/SebAustin/aria && cd aria
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r aria-agent/requirements.txt -r ui/requirements.txt
(cd aria-agent && ARIA_USE_MOCK=true uvicorn main:app --port 8000 &)
streamlit run ui/app.py            # → http://localhost:8501
```

Or with Docker:

```bash
docker compose up        # agent API :8000 + Streamlit UI :8501
```

Then pick a sample alert (e.g. *Lateral Movement – Pass the Hash*) and click **Investigate**.

---

## 🔌 Going live against Splunk

1. Install **Splunk Enterprise 9.x** (Developer License from [dev.splunk.com](https://dev.splunk.com) — 6 months).
2. Install **MCP Server** (Splunkbase app **7931**) and **AI Toolkit** (app **2890**); enable Foundation-Sec + CDTSM.
3. In the MCP Server app UI, generate an **encrypted bearer token** (shown once).
4. Seed demo data and verify connectivity:
   ```bash
   python scripts/gen_demo_data.py          # build the CSVs
   python scripts/seed_demo_data.py         # push to index=notable / net_traffic
   python scripts/verify_mcp.py             # list MCP tools + run one query
   ```
5. Configure `.env` (copy from [`.env.example`](.env.example)) and set `ARIA_USE_MOCK=false`.

```bash
| makeresults | eval sig="lateral movement"
| ai prompt="Triage: {sig}" provider=Splunk model=foundation-sec-1.1-8b-instruct
```

---

## 🧱 Repository layout

```
aria/            Splunk App (packaged as aria.tgz for Splunkbase / AppInspect)
  bin/           splunklib.ai entry point, tool registry, alert action, custom command
  default/       app.conf, savedsearches.conf (| ai + CDTSM), nav, dashboard view
  static/        appIcon.png (36×36) + appIcon_2x.png (72×72)
aria-agent/      FastAPI + LangGraph service (the interactive demo path)
  config.py      MCP client factory + mode switch
  nodes.py       collect / analyse / forecast / assemble nodes
  graph.py       StateGraph wiring
  mock_tools.py  offline Splunk stand-in over demo_data/ CSVs
  llm.py         OpenAI / Anthropic / heuristic fallback triage
  demo_data/     50 notable events + 576 net_traffic rows (CDTSM-valid)
ui/              Streamlit dashboard (animated agent steps + report card)
scripts/         gen_demo_data, seed_demo_data, verify_mcp, gen_assets
.github/         AppInspect CI (cloud + future tags)
architecture_diagram.png
```

---

## ⚙️ Configuration

All settings come from environment variables (see [`.env.example`](.env.example)). ARIA boots
with **no configuration at all** in mock mode.

| Variable | Default | Purpose |
|---|---|---|
| `ARIA_USE_MOCK` | `true` | `true` = offline synthetic data; `false` = live Splunk MCP |
| `SPLUNK_MCP_URL` | `https://localhost:8089/services/mcp/sse` | MCP Server endpoint |
| `SPLUNK_MCP_TOKEN` | — | Encrypted bearer token from the MCP Server app |
| `ARIA_LLM_PROVIDER` / `ARIA_SPLUNK_MODEL` | `Splunk` / `foundation-sec-1.1-8b-instruct` | `\| ai` routing |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | — | Python-side fallback LLM (optional) |

---

## 🧪 Dependencies

- **Python 3.12**
- Agent: FastAPI, Uvicorn, Pydantic, LangGraph, langchain-core, langchain-mcp-adapters, OpenAI, Anthropic, python-dotenv, httpx
- UI: Streamlit, httpx
- Splunk App (vendored into `aria/bin/lib/`): splunk-sdk, langgraph, langchain-mcp-adapters, anthropic, openai, pydantic
- Dev/CI: Pillow (asset generation), splunk-appinspect

Full pins in [`aria-agent/requirements.txt`](aria-agent/requirements.txt),
[`ui/requirements.txt`](ui/requirements.txt), [`aria/bin/requirements.txt`](aria/bin/requirements.txt).

---

## 🤝 How ARIA uses each Splunk capability

**Splunk MCP Server (Splunkbase 7931, v1.1.x)** — ARIA's *only* channel to Splunk data. The
Collector node initializes a `MultiServerMCPClient` over `streamable_http` with an encrypted
bearer token and calls `splunk_run_query`, `splunk_get_metadata`, and `splunk_run_saved_search`.
See [`aria-agent/nodes.py`](aria-agent/nodes.py) and [`aria-agent/config.py`](aria-agent/config.py).

**Foundation-Sec-1.1-8B-Instruct (Hosted Models)** — the Analyst node builds a `| makeresults …
| ai prompt="…" provider=Splunk model=foundation-sec-1.1-8b-instruct` search and runs it *through
the MCP tool*, so triage happens inside Splunk with zero data egress.

**Cisco CDTSM** — the Forecaster node runs `| timechart span=5m … | apply CDTSM bytes
forecast_k=12 holdback=12 conf_interval=95` to flag network egress anomalies with no training step.

**splunklib.ai (Developer Tools)** — [`aria/bin/aria_entry.py`](aria/bin/aria_entry.py) wraps the
same investigation as an in-Splunk modular input using `splunklib.ai.Agent` + a `ToolRegistry`,
and the app ships a custom search command (`aria_triage`) and alert action (`aria_investigate`).

---

## 📊 Impact

| Metric | Manual SOC | With ARIA |
|---|---|---|
| Alerts/day | 500 | 500 |
| Avg triage time | ~45 min | ~90 sec |
| Analyst log-reading | every alert | none (agent summarizes) |

---

## 📜 License

[MIT](LICENSE) — © 2026 Sebastien Austin.
