"""Tally the live watch to date: alerts, KEV hits and how early each hit was.

Reads watch/alerts.csv. "Found first" means the run detected the alert
before CISA listed the CVE. Lead days count from the run's detection day,
which is what a reader of the alerts would have had.

    python live_tally.py
"""
import csv
from collections import defaultdict
from datetime import date
from statistics import median

D = date.fromisoformat
rows = list(csv.DictReader(open("watch/alerts.csv", encoding="utf-8")))
by_arm = defaultdict(list)
for r in rows:
    by_arm[r["arm"]].append(r)

print(f"Live watch tally, {len(rows)} alert rows, latest signal {max(r['signal_date'] for r in rows)}")
for arm, alerts in by_arm.items():
    kev_hits = [r for r in alerts if r["kev_date"] and D(r["kev_date"]) > D(r["signal_date"])]
    first = [r for r in kev_hits if D(r["detected"]) < D(r["kev_date"])]
    leads = [(D(r["kev_date"]) - D(r["detected"])).days for r in first]
    any_hits = sum(r["hit"] == "yes" for r in alerts)
    lead = f", lead median {median(leads)} days, max {max(leads)}" if leads else ""
    print(f"\n{arm}: {len(alerts)} alerts, {len(kev_hits)} KEV hits, "
          f"{len(first)} found before CISA{lead}, {any_hits} KEV or honeypot hits")
    for r in sorted(first, key=lambda r: r["kev_date"]):
        print(f"  {r['cve']}: found {r['detected']}, KEV {r['kev_date']}, "
              f"{(D(r['kev_date']) - D(r['detected'])).days} days early ({r['trigger']})")
