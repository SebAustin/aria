"""Generate ARIA's synthetic demo datasets (deterministic — no live Splunk needed).

Writes two CSVs consumed by the offline mock layer and importable into Splunk:
  * aria-agent/demo_data/notable_events.csv  — 50 BOTS v3-style notable events
  * aria-agent/demo_data/net_traffic.csv     — 96x 5-min buckets per host (CDTSM-ready)

Run:  python scripts/gen_demo_data.py
"""
from __future__ import annotations

import csv
import math
import os
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "aria-agent", "demo_data")
os.makedirs(OUT, exist_ok=True)

BASE = datetime(2026, 6, 10, 14, 0, 0, tzinfo=timezone.utc)

# A small library of realistic notable signatures with associated metadata.
SIGNATURES = [
    ("Lateral Movement - Pass the Hash", "stash", 92,
     'EventCode=4625 LogonType=3 TargetUserName={user} WorkstationName=WKS-{n}'),
    ("T1059.001 PowerShell Encoded Execution", "wineventlog", 88,
     'powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA{n}'),
    ("Suspicious New Account Creation (T1136)", "wineventlog", 76,
     'EventCode=4720 NewTargetUserName=svc_{user} CallerUser=admin'),
    ("Brute Force - Multiple Failed Logons", "wineventlog", 64,
     'EventCode=4625 count=43 TargetUserName={user} src={ip}'),
    ("Data Exfiltration - Large Egress Transfer", "stream:http", 95,
     'method=POST bytes_out=84211200 dest=185.220.101.{n} uri=/upload'),
    ("C2 Beacon - Periodic Outbound Connection", "stream:tcp", 90,
     'dest_port=443 jitter=low interval=60s dest=45.142.212.{n}'),
    ("Privilege Escalation - Token Manipulation", "wineventlog", 81,
     'EventCode=4673 PrivilegeList=SeDebugPrivilege user={user}'),
    ("Malware - Ransomware File Marker", "sysmon", 97,
     'TargetFilename=C:\\Users\\{user}\\readme_RECOVER.txt Image=enc{n}.exe'),
    ("Phishing - Malicious Attachment Opened", "email", 58,
     'subject=Invoice_overdue.docm recipient={user}@corp.local'),
    ("DNS Tunneling - High Entropy Subdomain", "stream:dns", 72,
     'query=a8f3k2j9{n}.exfil.bad-domain.com qtype=TXT'),
]

USERS = ["jdoe", "asmith", "svc_backup", "mwilson", "rkhan", "admin", "lchen", "operator"]
HOSTS = ["10.1.2.50", "10.1.2.51", "10.4.7.22", "10.4.7.31", "172.16.3.9", "172.16.3.14"]


def write_notables() -> None:
    path = os.path.join(OUT, "notable_events.csv")
    fields = ["_time", "sid", "signature", "user", "src_ip", "risk_score",
              "sourcetype", "host", "_raw"]
    rows = []
    for i in range(50):
        sig, st, base_risk, raw_tpl = SIGNATURES[i % len(SIGNATURES)]
        user = USERS[i % len(USERS)]
        ip = HOSTS[i % len(HOSTS)]
        ts = (BASE + timedelta(minutes=i * 3)).strftime("%Y-%m-%dT%H:%M:%S")
        # vary risk a little but keep it deterministic
        risk = min(100, base_risk + (i % 5) - 2)
        raw = raw_tpl.format(user=user, ip=ip, n=1000 + i)
        rows.append({
            "_time": ts,
            "sid": str(12000 + i),
            "signature": sig,
            "user": user,
            "src_ip": ip,
            "risk_score": str(risk),
            "sourcetype": st,
            "host": "demo-host",
            "_raw": f'{ts} sig="{sig}" user="{user}" src_ip="{ip}" '
                    f'risk_score="{risk}" {raw}',
        })
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"  notable_events.csv  → {len(rows)} rows")


def write_net_traffic() -> None:
    """96 five-minute buckets (8h) per host = CDTSM-valid (>= 60 points).

    A couple of hosts get an injected egress spike in the most recent hour so the
    anomaly path has something to detect.
    """
    path = os.path.join(OUT, "net_traffic.csv")
    fields = ["_time", "src_ip", "bytes_out", "is_anomaly"]
    anomalous_hosts = {"10.1.2.50", "185.220.101.1004"}  # spiked
    rows = []
    for host in HOSTS:
        baseline = 1_200_000 + (hash(host) % 400_000)
        for b in range(96):
            ts = (BASE + timedelta(minutes=5 * b)).strftime("%Y-%m-%dT%H:%M:%S")
            # diurnal-ish wave + small deterministic noise
            wave = math.sin(b / 96 * 2 * math.pi) * 180_000
            noise = ((b * 37 + hash(host)) % 90_000) - 45_000
            val = baseline + wave + noise
            anom = 0
            # inject a spike in the last hour (buckets 84..95) for spiked hosts
            if host in anomalous_hosts and b >= 88:
                val *= 6.5
                anom = 1
            rows.append({
                "_time": ts,
                "src_ip": host,
                "bytes_out": str(int(max(val, 0))),
                "is_anomaly": str(anom),
            })
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"  net_traffic.csv     → {len(rows)} rows "
          f"({len(HOSTS)} hosts x 96 buckets)")


if __name__ == "__main__":
    print("Generating ARIA demo data:")
    write_notables()
    write_net_traffic()
    print(f"Done → {OUT}")
