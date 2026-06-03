"""Seed a live Splunk instance with ARIA's synthetic demo data.

Reads the CSVs produced by ``gen_demo_data.py`` and pushes them into
``index=notable`` and ``index=net_traffic`` via the Splunk Python SDK. Safe to
re-run (creates indexes if missing).

Run once after Splunk install:
    pip install splunk-sdk
    python scripts/seed_demo_data.py
"""
from __future__ import annotations

import csv
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "aria-agent", "demo_data")


def _connect():
    import splunklib.client as client

    return client.connect(
        host=os.getenv("SPLUNK_HOST", "localhost"),
        port=int(os.getenv("SPLUNK_PORT", "8089")),
        username=os.getenv("SPLUNK_USERNAME", "admin"),
        password=os.getenv("SPLUNK_PASSWORD", "changed!"),
        autologin=True,
    )


def _ensure_index(svc, name: str):
    if name not in [i.name for i in svc.indexes]:
        print(f"  creating index '{name}'")
        svc.indexes.create(name)
    return svc.indexes[name]


def _rows(filename: str):
    path = os.path.join(DATA, filename)
    if not os.path.exists(path):
        sys.exit(f"Missing {path}. Run `python scripts/gen_demo_data.py` first.")
    with open(path, newline="", encoding="utf-8") as fh:
        yield from csv.DictReader(fh)


def main() -> int:
    try:
        svc = _connect()
    except Exception as exc:  # noqa: BLE001
        sys.exit(f"Could not connect to Splunk: {exc}\n"
                 f"Set SPLUNK_HOST/PORT/USERNAME/PASSWORD env vars.")

    notable = _ensure_index(svc, "notable")
    n = 0
    for row in _rows("notable_events.csv"):
        notable.submit(row["_raw"], sourcetype=row.get("sourcetype", "stash"),
                       host=row.get("host", "demo-host"))
        n += 1
    print(f"  seeded {n} notable events")

    net = _ensure_index(svc, "net_traffic")
    m = 0
    for row in _rows("net_traffic.csv"):
        raw = (f'{row["_time"]} src_ip="{row["src_ip"]}" '
               f'bytes_out={row["bytes_out"]}')
        net.submit(raw, sourcetype="net:traffic", host="demo-host")
        m += 1
    print(f"  seeded {m} net_traffic metric rows")
    print("Done. Verify with:  | tstats count where index=notable OR index=net_traffic by index")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
