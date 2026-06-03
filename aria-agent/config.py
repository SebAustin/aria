"""Central configuration + MCP client factory for the ARIA agent service.

ARIA is designed to run in two modes:

* **mock mode** (``ARIA_USE_MOCK=true``, the default): no Splunk required. Tools are
  served by :mod:`mock_tools`, which read the synthetic CSVs in ``demo_data/`` and
  simulate ``| ai`` / ``| apply CDTSM``. This is what judges run out of the box.
* **live mode** (``ARIA_USE_MOCK=false``): tools come from the official Splunk MCP
  Server over ``streamable_http`` with an encrypted bearer token.

Both modes expose the *same* tool surface (``splunk_run_query``,
``splunk_get_metadata``, ``splunk_run_saved_search``) so the LangGraph nodes never
branch on mode.
"""
from __future__ import annotations

import os
from functools import lru_cache

from dotenv import load_dotenv

load_dotenv()


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Settings:
    """Lazily-read process configuration. Importing this module never fails."""

    use_mock: bool = _as_bool(os.getenv("ARIA_USE_MOCK"), default=True)

    # Splunk MCP
    mcp_url: str = os.getenv("SPLUNK_MCP_URL", "https://localhost:8089/services/mcp/sse")
    mcp_token: str = os.getenv("SPLUNK_MCP_TOKEN", "")

    # LLM routing for the Analyst node
    llm_provider: str = os.getenv("ARIA_LLM_PROVIDER", "Splunk")
    splunk_model: str = os.getenv("ARIA_SPLUNK_MODEL", "foundation-sec-1.1-8b-instruct")
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    anthropic_api_key: str = os.getenv("ANTHROPIC_API_KEY", "")
    anthropic_model: str = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")

    # Service
    api_host: str = os.getenv("ARIA_API_HOST", "0.0.0.0")
    api_port: int = int(os.getenv("ARIA_API_PORT", "8000"))


settings = Settings()


def make_mcp_client():
    """Return a live ``MultiServerMCPClient`` for the Splunk MCP Server.

    Only called in live mode. Raises a clear error if the dependency or token is
    missing so the failure is obvious rather than a deep import traceback.
    """
    if not settings.mcp_token:
        raise RuntimeError(
            "SPLUNK_MCP_TOKEN is empty. Generate an encrypted bearer token in the "
            "Splunk MCP Server app UI, or set ARIA_USE_MOCK=true to run offline."
        )
    try:
        from langchain_mcp_adapters.client import MultiServerMCPClient
    except ImportError as exc:  # pragma: no cover - dependency guidance
        raise RuntimeError(
            "langchain-mcp-adapters is not installed. `pip install -r requirements.txt`."
        ) from exc

    return MultiServerMCPClient(
        {
            "splunk": {
                "transport": "streamable_http",
                "url": settings.mcp_url,
                "headers": {"Authorization": f"Bearer {settings.mcp_token}"},
            }
        }
    )


@lru_cache(maxsize=1)
def demo_data_dir() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_data")
