"""Smoke-test the Splunk MCP Server connection used by ARIA's live mode.

Lists the available MCP tools and runs one ``splunk_run_query`` so you can confirm
the encrypted bearer token works before recording a demo.

    export SPLUNK_MCP_URL=...   SPLUNK_MCP_TOKEN=...
    python scripts/verify_mcp.py
"""
from __future__ import annotations

import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "aria-agent"))


async def main() -> int:
    from config import make_mcp_client  # noqa: PLC0415

    if not os.getenv("SPLUNK_MCP_TOKEN"):
        sys.exit("SPLUNK_MCP_TOKEN not set. Generate one in the MCP Server app UI.")

    client = make_mcp_client()
    print(f"Connecting to {os.getenv('SPLUNK_MCP_URL')} ...")
    try:
        async with client as session:
            tools = await session.get_tools()
    except TypeError:
        tools = await client.get_tools()

    print(f"\nAvailable MCP tools ({len(tools)}):")
    for t in tools:
        print(f"  • {getattr(t, 'name', t)}")

    run_query = next((t for t in tools if getattr(t, "name", "") == "splunk_run_query"), None)
    if run_query is None:
        sys.exit("splunk_run_query not found — check the MCP Server app is enabled.")

    print("\nRunning a test query (| metadata type=sourcetypes index=notable) ...")
    result = await run_query.ainvoke({
        "query": "| metadata type=sourcetypes index=notable",
        "earliest_time": "-24h", "latest_time": "now",
    })
    rows = result.get("results", []) if isinstance(result, dict) else result
    print(f"  → {len(rows)} row(s) returned. MCP connection OK ✅")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
