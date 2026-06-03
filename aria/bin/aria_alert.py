"""Custom alert action handler: `aria_investigate`.

Triggered when a notable search fires. Reads the alert payload from stdin, forwards
the triggering event to the ARIA agent service, and logs the structured report.
Designed to be safe in AppInspect: no hard-coded credentials, stdlib-only.
"""
import json
import sys
import urllib.request


def _log(message: str) -> None:
    sys.stderr.write(f"aria_investigate - {message}\n")


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        _log("ERROR could not parse alert payload from stdin")
        return 2

    config = payload.get("configuration", {})
    endpoint = config.get("_aria_endpoint", "http://localhost:8000/investigate")
    sid = payload.get("sid", "")
    search_name = payload.get("search_name", "unknown")

    alert_query = (
        f'search index=notable sid="{sid}" | head 1 '
        f"| table _time, signature, user, src_ip, risk_score, _raw"
    )
    body = json.dumps({"alert_query": alert_query}).encode("utf-8")
    req = urllib.request.Request(
        endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
            report = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        _log(f"ERROR ARIA service call failed for '{search_name}': {exc}")
        return 3

    _log(
        f"INFO ARIA report for '{search_name}': severity={report.get('severity')} "
        f"cvss={report.get('cvss')} ttps={report.get('mitre_ttps')} "
        f"anomaly={report.get('network_anomaly')}"
    )
    return 0


if __name__ == "__main__":
    # Splunk invokes custom alert actions with the literal arg '--execute'.
    if len(sys.argv) > 1 and sys.argv[1] == "--execute":
        sys.exit(main())
    _log("ERROR unsupported invocation; expected --execute")
    sys.exit(1)
