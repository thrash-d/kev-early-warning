"""How long KEV's ransomware flag lags listing, and which listings get it.

Reads data/ransomware_flips.json from ransomware_flips.py, plus kev, signals and poc_repos_seen.
"""
import json
from pathlib import Path

import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
HISTORY_START = "2025-01-27"  # first cisagov/kev-data snapshot
SHARE_START, SHARE_END = "2022-01-01", "2024-12-31"  # later listings have had too little time to flip
VENDORS = ["Microsoft", "Oracle", "Cisco", "Adobe", "Apache", "Apple", "Google"]

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)

con.execute("CREATE TEMP TABLE flips (cve VARCHAR, date_added DATE, flip DATE)")
con.executemany("INSERT INTO flips VALUES (?, ?, ?)", json.loads(Path("data/ransomware_flips.json").read_text()))

print("== Unknown -> Known flips: n, median lag, p25, p75, max lag (days), first and last flip")
print("  ", q("""SELECT count(*), median(flip - date_added), quantile_disc(flip - date_added, 0.25),
                    quantile_disc(flip - date_added, 0.75), max(flip - date_added), min(flip), max(flip) FROM flips""")[0])
print(f"\n== Entries added after {HISTORY_START}: n, Known today, Known by a flip after listing")
print("  ", q(f"""SELECT count(*), count(*) FILTER (ransomware = 'Known'),
                     count(*) FILTER (ransomware = 'Known' AND cve IN (SELECT cve FROM flips))
                  FROM kev WHERE date_added > DATE '{HISTORY_START}'""")[0])

print(f"\n== Ransomware Known share, listings {SHARE_START} to {SHARE_END}, backfill excluded")
base = f"""(SELECT * FROM kev WHERE date_added BETWEEN DATE '{SHARE_START}' AND DATE '{SHARE_END}'
            AND date_added NOT IN ({backfill}))"""
poc_before = "(SELECT 1 FROM poc_repos_seen p WHERE p.cve = k.cve AND p.created < k.date_added)"
groups = {
    "PoC on GitHub before listing": f"EXISTS {poc_before}",
    "No PoC before listing": f"NOT EXISTS {poc_before}",
    "Vendor-disclosed zero-day": "cve IN (SELECT cve FROM signals WHERE source IN ('msrc_itw', 'p0_itw'))",
    "Metasploit module exists today": "cve IN (SELECT cve FROM signals WHERE source = 'metasploit')",
}
for label, cond in groups.items():
    n, share = q(f"SELECT count(*), avg((ransomware = 'Known')::INT) FROM {base} k WHERE {cond}")[0]
    print(f"   {label:32} n={n:4} Known {share:5.1%}")
vendors = ", ".join(f"'{v}'" for v in VENDORS)
for vendor, n, share in q(f"""SELECT vendor, count(*), avg((ransomware = 'Known')::INT) FROM {base} k
                              WHERE vendor IN ({vendors}) GROUP BY 1 ORDER BY 3 DESC, 2 DESC"""):
    print(f"   vendor {vendor:25} n={n:4} Known {share:5.1%}")
