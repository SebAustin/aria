"""Analyst LLM fallback chain + deterministic heuristic triage.

Priority order (highest first), all returning the same triage dict shape:
  1. Direct OpenAI  (if OPENAI_API_KEY set)
  2. Direct Anthropic (if ANTHROPIC_API_KEY set)
  3. Heuristic triage (always available, fully offline)

The SPL `| ai` paths (Foundation-Sec / AITK-OpenAI) are attempted *inside the
Analyst node*; this module is the Python-side safety net when those are absent.
"""
from __future__ import annotations

import json
import re

from config import settings
from prompts import TRIAGE_SYSTEM, TRIAGE_USER_TEMPLATE

_DEFAULT_TRIAGE = {
    "severity": "unknown",
    "mitre_techniques": [],
    "cvss_estimate": 0.0,
    "rationale": "",
    "next_action": "Manual review required",
}


def coerce_triage(text: str) -> dict:
    """Best-effort parse of an LLM/`| ai` response into the triage dict."""
    if not text:
        return dict(_DEFAULT_TRIAGE)
    # strip code fences / leading prose, grab the first balanced {...}
    match = re.search(r"\{.*\}", text, re.DOTALL)
    candidate = match.group(0) if match else text
    try:
        data = json.loads(candidate)
    except (json.JSONDecodeError, TypeError):
        return {**_DEFAULT_TRIAGE, "rationale": text.strip()[:400]}
    out = dict(_DEFAULT_TRIAGE)
    out.update({k: data[k] for k in _DEFAULT_TRIAGE if k in data})
    # normalise types
    try:
        out["cvss_estimate"] = round(float(out["cvss_estimate"]), 1)
    except (TypeError, ValueError):
        out["cvss_estimate"] = 0.0
    if isinstance(out["mitre_techniques"], str):
        out["mitre_techniques"] = [
            t.strip() for t in out["mitre_techniques"].split(",") if t.strip()
        ]
    return out


# ── Heuristic (offline) triage ───────────────────────────────────────────────
_SIGNATURE_RULES = [
    (r"pass[\s-]?the[\s-]?hash|lateral movement",
     {"sev": "critical", "ttps": ["T1550.002", "T1021"], "cvss": 8.2,
      "action": "Isolate the source host and disable the implicated account immediately."}),
    (r"powershell|encodedcommand|t1059\.001",
     {"sev": "high", "ttps": ["T1059.001"], "cvss": 7.8,
      "action": "Capture the PowerShell command line and kill the parent process."}),
    (r"persistence|new account|account creation|t1098",
     {"sev": "high", "ttps": ["T1098", "T1136"], "cvss": 7.1,
      "action": "Audit recent account/role changes and revoke unexpected grants."}),
    (r"brute|4625|failed logon|password spray",
     {"sev": "medium", "ttps": ["T1110"], "cvss": 5.9,
      "action": "Enforce lockout on the targeted account and review source IP reputation."}),
    (r"exfil|egress|data transfer|c2|beacon",
     {"sev": "critical", "ttps": ["T1041", "T1071"], "cvss": 8.6,
      "action": "Block the destination at the egress firewall and preserve packet capture."}),
    (r"ransomware|encrypted for impact|recover|\.enc|readme_recover",
     {"sev": "critical", "ttps": ["T1486"], "cvss": 9.4,
      "action": "Isolate affected hosts from the network and trigger the ransomware IR playbook."}),
    (r"token manipulation|privilege escalation|sedebugprivilege|4673",
     {"sev": "high", "ttps": ["T1134"], "cvss": 7.6,
      "action": "Suspend the process holding the elevated token and review privilege grants."}),
    (r"dns tunnel|high entropy|txt record|qtype=txt",
     {"sev": "high", "ttps": ["T1071.004"], "cvss": 7.2,
      "action": "Sinkhole the suspicious domain and inspect DNS TXT traffic from the host."}),
    (r"phishing|attachment|\.docm|spearphish",
     {"sev": "medium", "ttps": ["T1566.001"], "cvss": 6.2,
      "action": "Quarantine the message, pull the attachment, and detonate it in a sandbox."}),
]


def heuristic_triage(event: dict) -> dict:
    sig = str(event.get("signature", "")).lower()
    raw = str(event.get("_raw", "")).lower()
    haystack = f"{sig} {raw}"
    try:
        risk = float(event.get("risk_score", 0) or 0)
    except (TypeError, ValueError):
        risk = 0.0

    for pattern, rule in _SIGNATURE_RULES:
        if re.search(pattern, haystack):
            sev = rule["sev"]
            if risk >= 90 and sev == "high":
                sev = "critical"
            return {
                "severity": sev,
                "mitre_techniques": rule["ttps"],
                "cvss_estimate": rule["cvss"],
                "rationale": (
                    f"Signature '{event.get('signature', 'unknown')}' matched a known "
                    f"high-risk pattern with risk score {int(risk)}. Mapped to "
                    f"{', '.join(rule['ttps'])} based on observed behaviour."
                ),
                "next_action": rule["action"],
            }

    sev = "high" if risk >= 80 else "medium" if risk >= 50 else "low"
    return {
        "severity": sev,
        "mitre_techniques": [],
        "cvss_estimate": round(min(risk / 10.0, 10.0), 1),
        "rationale": (
            f"No known signature pattern matched; severity derived from risk score "
            f"{int(risk)}."
        ),
        "next_action": "Review the raw event and confirm whether this is expected activity.",
    }


# ── Direct Python LLM calls (optional) ───────────────────────────────────────
def _openai_triage(event: dict) -> dict | None:
    if not settings.openai_api_key:
        return None
    try:
        from openai import OpenAI
    except ImportError:
        return None
    user = TRIAGE_USER_TEMPLATE.format(
        signature=event.get("signature", "unknown"),
        user=event.get("user", "unknown"),
        src_ip=event.get("src_ip", "0.0.0.0"),
        risk_score=event.get("risk_score", "0"),
        raw=str(event.get("_raw", ""))[:500],
    )
    client = OpenAI(api_key=settings.openai_api_key)
    resp = client.chat.completions.create(
        model=settings.openai_model,
        messages=[
            {"role": "system", "content": TRIAGE_SYSTEM},
            {"role": "user", "content": user},
        ],
        temperature=0,
    )
    return coerce_triage(resp.choices[0].message.content or "")


def _anthropic_triage(event: dict) -> dict | None:
    if not settings.anthropic_api_key:
        return None
    try:
        import anthropic
    except ImportError:
        return None
    user = TRIAGE_USER_TEMPLATE.format(
        signature=event.get("signature", "unknown"),
        user=event.get("user", "unknown"),
        src_ip=event.get("src_ip", "0.0.0.0"),
        risk_score=event.get("risk_score", "0"),
        raw=str(event.get("_raw", ""))[:500],
    )
    client = anthropic.Anthropic(api_key=settings.anthropic_api_key)
    msg = client.messages.create(
        model=settings.anthropic_model,
        max_tokens=512,
        system=TRIAGE_SYSTEM,
        messages=[{"role": "user", "content": user}],
    )
    return coerce_triage(msg.content[0].text if msg.content else "")


def python_fallback_triage(event: dict) -> tuple[dict, str]:
    """Return (triage_dict, path_label) using the best available Python path."""
    for fn, label in ((_openai_triage, "python-openai"),
                       (_anthropic_triage, "python-anthropic")):
        try:
            result = fn(event)
            if result:
                return result, label
        except Exception:  # pragma: no cover - network/credentials best-effort
            continue
    return heuristic_triage(event), "heuristic"
