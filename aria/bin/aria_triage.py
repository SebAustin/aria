"""Custom streaming search command: `aria_triage`.

Usage in SPL:
    ... | table signature, user, src_ip, risk_score, _raw | aria_triage

For each input event it produces a heuristic triage (severity, mitre_techniques,
cvss_estimate, next_action). The heuristic is self-contained so the command works
with no external dependencies; when the ARIA service / Foundation-Sec is available,
prefer the `| ai` saved searches for model-backed triage.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "lib"))

from splunklib.searchcommands import (  # noqa: E402
    Configuration,
    StreamingCommand,
    dispatch,
)

# Minimal, dependency-free signature → triage mapping (mirrors aria-agent/llm.py).
_RULES = [
    (("pass the hash", "lateral movement"), ("critical", "T1550.002,T1021", 8.2,
     "Isolate the source host and disable the implicated account immediately.")),
    (("powershell", "encodedcommand"), ("high", "T1059.001", 7.8,
     "Capture the PowerShell command line and kill the parent process.")),
    (("new account", "persistence", "t1098"), ("high", "T1098,T1136", 7.1,
     "Audit recent account/role changes and revoke unexpected grants.")),
    (("brute", "failed logon", "password spray"), ("medium", "T1110", 5.9,
     "Enforce lockout on the targeted account and review source IP reputation.")),
    (("exfil", "egress", "c2", "beacon"), ("critical", "T1041,T1071", 8.6,
     "Block the destination at the egress firewall and preserve packet capture.")),
    (("ransomware", "recover", ".enc"), ("critical", "T1486", 9.4,
     "Isolate affected hosts and trigger the ransomware IR playbook.")),
    (("token manipulation", "sedebugprivilege", "4673"), ("high", "T1134", 7.6,
     "Suspend the process holding the elevated token and review privilege grants.")),
    (("dns tunnel", "high entropy", "qtype=txt"), ("high", "T1071.004", 7.2,
     "Sinkhole the suspicious domain and inspect DNS TXT traffic.")),
    (("phishing", ".docm", "attachment"), ("medium", "T1566.001", 6.2,
     "Quarantine the message and detonate the attachment in a sandbox.")),
]


def _triage(signature: str, raw: str, risk: str):
    hay = f"{signature} {raw}".lower()
    for needles, (sev, ttps, cvss, action) in _RULES:
        if any(n in hay for n in needles):
            return sev, ttps, cvss, action
    try:
        r = float(risk or 0)
    except ValueError:
        r = 0.0
    sev = "high" if r >= 80 else "medium" if r >= 50 else "low"
    return sev, "", round(min(r / 10.0, 10.0), 1), "Review the raw event for expected activity."


@Configuration()
class AriaTriageCommand(StreamingCommand):
    def stream(self, records):
        for record in records:
            sev, ttps, cvss, action = _triage(
                record.get("signature", ""),
                record.get("_raw", ""),
                record.get("risk_score", "0"),
            )
            record["aria_severity"] = sev
            record["aria_mitre_techniques"] = ttps
            record["aria_cvss"] = cvss
            record["aria_next_action"] = action
            yield record


if __name__ == "__main__":
    dispatch(AriaTriageCommand, sys.argv, sys.stdin, sys.stdout, __name__)
