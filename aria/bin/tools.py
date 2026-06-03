"""Local SPL tool registry for the in-Splunk ARIA agent (splunklib.ai path).

These wrap ``service.jobs`` so the agent can run the *same* three operations the
external MCP client exposes — query, metadata, saved-search — but using the local
Splunk Python SDK already available inside a Splunk app context.
"""
from __future__ import annotations

import json


def _results_to_dicts(job) -> list[dict]:
    import splunklib.results as results  # noqa: PLC0415

    reader = results.JSONResultsReader(job.results(output_mode="json"))
    out = []
    for row in reader:
        if isinstance(row, dict):
            out.append(row)
    return out


def splunk_run_query(service, query: str, earliest_time: str = "-24h",
                     latest_time: str = "now") -> str:
    """Run a oneshot SPL search and return JSON rows."""
    kwargs = {"earliest_time": earliest_time, "latest_time": latest_time,
              "output_mode": "json", "exec_mode": "blocking"}
    job = service.jobs.create(query, **kwargs)
    return json.dumps({"results": _results_to_dicts(job)})


def splunk_get_metadata(service, index: str = "notable",
                        info: str = "sourcetypes") -> str:
    query = f"| metadata type={info} index={index}"
    job = service.jobs.create(query, output_mode="json", exec_mode="blocking")
    return json.dumps({"results": _results_to_dicts(job)})


def splunk_run_saved_search(service, name: str) -> str:
    saved = service.saved_searches[name]
    job = saved.dispatch()
    # wait for completion
    while not job.is_done():
        job.refresh()
    return json.dumps({"results": _results_to_dicts(job)})


def build_tool_registry(service):
    """Return a splunklib.ai ToolRegistry bound to this service.

    Falls back to a plain dict of callables if ToolRegistry is unavailable, so the
    module imports cleanly outside a full AITK runtime.
    """
    try:
        from splunklib.ai import ToolRegistry  # noqa: PLC0415
    except Exception:  # pragma: no cover
        return {
            "splunk_run_query": lambda q, **k: splunk_run_query(service, q, **k),
            "splunk_get_metadata": lambda **k: splunk_get_metadata(service, **k),
            "splunk_run_saved_search": lambda name: splunk_run_saved_search(service, name),
        }

    registry = ToolRegistry()

    @registry.tool(description="Run an SPL search and return JSON result rows.")
    def run_query(query: str, earliest_time: str = "-24h", latest_time: str = "now") -> str:
        return splunk_run_query(service, query, earliest_time, latest_time)

    @registry.tool(description="List active sourcetypes/sources/hosts for an index.")
    def get_metadata(index: str = "notable", info: str = "sourcetypes") -> str:
        return splunk_get_metadata(service, index, info)

    @registry.tool(description="Dispatch a saved search by name and return its results.")
    def run_saved_search(name: str) -> str:
        return splunk_run_saved_search(service, name)

    return registry
