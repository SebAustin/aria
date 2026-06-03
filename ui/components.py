"""Reusable Streamlit render helpers for the ARIA UI."""
from __future__ import annotations

import os

import streamlit as st

SEV_COLOR = {
    "critical": "#e5484d",
    "high": "#f5a524",
    "medium": "#f3d144",
    "low": "#46a758",
    "unknown": "#8b8b8b",
}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "unknown": "⚪"}
STATUS_ICON = {"ok": "✅", "warn": "⚠️", "error": "❌"}


def inject_css() -> None:
    css_path = os.path.join(os.path.dirname(__file__), "styles.css")
    if os.path.exists(css_path):
        with open(css_path, encoding="utf-8") as fh:
            st.markdown(f"<style>{fh.read()}</style>", unsafe_allow_html=True)


def severity_badge(sev: str) -> str:
    sev = (sev or "unknown").lower()
    color = SEV_COLOR.get(sev, SEV_COLOR["unknown"])
    return (
        f"<span class='sev-badge' style='background:{color}'>"
        f"{SEV_EMOJI.get(sev, '⚪')} {sev.upper()}</span>"
    )


def render_steps(container, plan, *, active=None, done=None, real_steps=None) -> None:
    """Render the agent step tree. `real_steps` (from the API) overrides labels/detail."""
    done = done or []
    detail_by_node = {s["node"]: s for s in (real_steps or [])}
    rows = []
    for idx, (node, label) in enumerate(plan):
        if real_steps is not None and node in detail_by_node:
            s = detail_by_node[node]
            icon = STATUS_ICON.get(s.get("status", "ok"), "✅")
            detail = s.get("detail", "")
            ms = s.get("elapsed_ms", 0)
            rows.append(
                f"<div class='step done'><div class='step-head'>{icon} "
                f"<b>{label}</b><span class='step-ms'>{ms} ms</span></div>"
                f"<div class='step-detail'>{detail}</div></div>"
            )
        elif idx in done:
            rows.append(
                f"<div class='step done'><div class='step-head'>✅ <b>{label}</b></div></div>"
            )
        elif idx == active:
            rows.append(
                f"<div class='step active'><div class='step-head'>⏳ <b>{label}</b>"
                f"<span class='spinner'></span></div></div>"
            )
        else:
            rows.append(
                f"<div class='step pending'><div class='step-head'>○ {label}</div></div>"
            )
    container.markdown("".join(rows), unsafe_allow_html=True)


def render_report(st_mod, report: dict) -> None:
    sev = report.get("severity", "unknown")
    c1, c2, c3, c4 = st_mod.columns(4)
    c1.markdown("**Severity**")
    c1.markdown(severity_badge(sev), unsafe_allow_html=True)
    c2.metric("CVSS", f"{report.get('cvss', 0):.1f}")
    c3.metric("MITRE TTPs", len(report.get("mitre_ttps", [])))
    c4.metric("Net anomaly", "YES 🚨" if report.get("network_anomaly") else "No ✅")

    st_mod.markdown("**MITRE ATT&CK techniques**")
    ttps = report.get("mitre_ttps", [])
    if ttps:
        st_mod.markdown(
            " ".join(f"<span class='ttp-chip'>{t}</span>" for t in ttps),
            unsafe_allow_html=True,
        )
    else:
        st_mod.caption("None identified")

    st_mod.markdown("**Analyst rationale**")
    st_mod.info(report.get("rationale", "—"))

    st_mod.markdown("**Recommended next action**")
    st_mod.warning(report.get("next_action", "Manual review required"))

    if report.get("network_anomaly") and report.get("anomaly_detail"):
        d = report["anomaly_detail"]
        st_mod.markdown("**CDTSM anomaly detail**")
        st_mod.code(
            f"peak={d.get('peak_bytes', '?')} bytes  "
            f"baseline={d.get('baseline_bytes', '?')} bytes  "
            f"anomalous_buckets={d.get('anomalous_buckets', '?')}"
        )

    meta = (
        f"events analysed: {report.get('raw_events_analysed', 0)} · "
        f"mode: {report.get('source_mode', '?')} · "
        f"triage path: {report.get('llm_path', '?')}"
    )
    st_mod.caption(meta)
    with st_mod.expander("Full JSON report"):
        st_mod.json(report)
