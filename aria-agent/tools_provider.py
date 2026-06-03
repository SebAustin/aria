"""Resolve the Splunk tool surface for whichever mode ARIA is in.

Returns an async context manager yielding ``(tools, source_mode)`` so live-mode
MCP sessions are properly opened/closed and mock-mode is a no-op.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from config import make_mcp_client, settings
from mock_tools import get_mock_tools


@asynccontextmanager
async def acquire_tools():
    if settings.use_mock:
        yield get_mock_tools(), "mock"
        return

    client = make_mcp_client()
    # langchain-mcp-adapters exposes either an async context manager or a plain
    # get_tools(); support both shapes defensively.
    try:
        async with client as session:
            tools = await session.get_tools()
            yield tools, "live"
    except TypeError:
        tools = await client.get_tools()
        yield tools, "live"
