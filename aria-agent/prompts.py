"""All LLM prompts for ARIA, kept as module constants for easy auditing.

The Analyst node injects event fields into ``TRIAGE_PROMPT`` and sends it through
``| ai`` (Foundation-Sec) in live mode, or a Python LLM / heuristic in fallback.
"""

TRIAGE_SYSTEM = (
    "You are ARIA, a Tier-1 SOC analyst running on Splunk Foundation-Sec AI. "
    "You triage notable security events quickly and precisely."
)

# NOTE: keep this single-line-friendly — it is embedded inside an SPL string for
# `| ai prompt="..."`. Curly-brace fields are filled by str.format in the Analyst.
TRIAGE_PROMPT = (
    "Analyse this Splunk notable security event and return ONLY valid minified JSON "
    "with exactly these keys: "
    'severity (one of "critical","high","medium","low"), '
    "mitre_techniques (array of ATT&CK technique IDs e.g. [\"T1059.001\",\"T1098\"]), "
    "cvss_estimate (number 0-10), "
    "rationale (two short sentences, plain English), "
    "next_action (one imperative sentence the analyst should take now). "
    "Event: signature={signature} | user={user} | src_ip={src_ip} | "
    "risk_score={risk_score} | raw={raw}"
)

# Used only by the direct-Python LLM fallback (OpenAI / Anthropic), which expects
# a system + user split rather than a single SPL-embedded string.
TRIAGE_USER_TEMPLATE = (
    "Triage this Splunk notable event. Return ONLY minified JSON with keys "
    "severity, mitre_techniques, cvss_estimate, rationale, next_action.\n\n"
    "signature: {signature}\n"
    "user: {user}\n"
    "src_ip: {src_ip}\n"
    "risk_score: {risk_score}\n"
    "raw: {raw}\n"
)
