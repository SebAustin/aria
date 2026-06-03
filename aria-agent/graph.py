"""LangGraph StateGraph wiring for ARIA.

    collect → analyse → forecast → assemble → END
"""
from __future__ import annotations

from langgraph.graph import END, StateGraph

from models import IncidentState
from nodes import (
    make_analyse_node,
    make_assemble_node,
    make_collect_node,
    make_forecast_node,
)


def build_graph(tools: list, source_mode: str = "mock"):
    graph = StateGraph(IncidentState)
    graph.add_node("collect", make_collect_node(tools))
    graph.add_node("analyse", make_analyse_node(tools))
    graph.add_node("forecast", make_forecast_node(tools))
    graph.add_node("assemble", make_assemble_node(source_mode))

    graph.set_entry_point("collect")
    graph.add_edge("collect", "analyse")
    graph.add_edge("analyse", "forecast")
    graph.add_edge("forecast", "assemble")
    graph.add_edge("assemble", END)
    return graph.compile()
