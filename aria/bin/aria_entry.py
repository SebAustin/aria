"""ARIA modular input — autonomous notable triage inside Splunk via splunklib.ai.

Registers a modular input ``aria_monitor`` that, on each interval, asks an
``splunklib.ai.Agent`` to triage recent notables using the bundled ToolRegistry
(see :mod:`tools`). The agent's structured report is written back to Splunk as an
``aria:triage`` event so it is searchable and dashboard-able.

This is the in-Splunk packaging path (Best Use of Splunk Developer Tools); the
external FastAPI/LangGraph service is the interactive demo path. Both share the
same investigation contract.
"""
import os
import sys

# vendored third-party libs live under bin/lib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "lib"))

from splunklib.modularinput import Argument, Event, Scheme, Script  # noqa: E402

SYSTEM_PROMPT = (
    "You are ARIA, an autonomous Splunk SOC analyst. When given a Splunk notable "
    "event, use your tools to pull the raw data, triage it with Foundation-Sec, "
    "check for network egress anomalies with CDTSM, and return a structured JSON "
    "incident report with keys: severity, mitre_techniques, cvss_estimate, "
    "rationale, next_action, network_anomaly."
)


class ARIAInput(Script):
    def get_scheme(self):
        scheme = Scheme("ARIA Autonomous SOC Investigator")
        scheme.description = "Automatically triages notable events using Splunk AI."
        scheme.use_external_validation = False
        scheme.use_single_instance = False

        index_arg = Argument("index")
        index_arg.title = "Notable index"
        index_arg.data_type = Argument.data_type_string
        index_arg.required_on_create = True
        scheme.add_argument(index_arg)

        limit_arg = Argument("limit")
        limit_arg.title = "Max notables per run"
        limit_arg.data_type = Argument.data_type_number
        limit_arg.required_on_create = False
        scheme.add_argument(limit_arg)
        return scheme

    def stream_events(self, inputs, ew):
        import asyncio

        for _name, item in inputs.inputs.items():
            asyncio.run(self._run(item, ew))

    async def _run(self, item, ew):
        index = item.get("index", "notable")
        limit = int(item.get("limit", 10) or 10)

        # splunklib.ai ships with AITK; import lazily so packaging never hard-fails.
        from splunklib.ai import Agent, AnthropicModel  # noqa: PLC0415
        from splunklib.ai.messages import HumanMessage  # noqa: PLC0415

        from tools import build_tool_registry  # noqa: PLC0415

        model = AnthropicModel(
            model=os.environ.get("ARIA_MODEL", "claude-sonnet-4-6"),
            api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
        )
        registry = build_tool_registry(self.service)

        async with Agent(
            model=model,
            service=self.service,
            tools=registry,
            system_prompt=SYSTEM_PROMPT,
        ) as agent:
            resp = await agent.invoke(
                [HumanMessage(content=f"Triage the {limit} most recent notables in index={index}.")]
            )
            report = resp.final_message.content
            event = Event()
            event.data = report
            event.sourcetype = "aria:triage"
            ew.write_event(event)


if __name__ == "__main__":
    sys.exit(ARIAInput().run(sys.argv))
