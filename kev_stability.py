"""How stable is KEV as ground truth? Date rewrites and removals across cisagov/kev-data history, and time to KEV by year."""
import json
import subprocess
from pathlib import Path

import duckdb

REPO = Path(__file__).parent / "data" / "kev-data"
FILE = "known_exploited_vulnerabilities.json"


def git(*a):
    return subprocess.run(["git", "-C", str(REPO), *a], capture_output=True, check=True).stdout


commits = git("log", "--reverse", "--first-parent", "--format=%H %cs", "--", FILE).decode().split()
prev, rewrites, removals, readds = None, [], [], []
ever = set()
for sha, day in zip(commits[::2], commits[1::2], strict=True):
    try:
        cur = {v["cveID"]: v["dateAdded"] for v in json.loads(git("show", f"{sha}:{FILE}"))["vulnerabilities"]}
    except ValueError:
        continue
    if prev is not None:
        rewrites += [(c, prev[c], cur[c], day) for c in cur.keys() & prev.keys() if cur[c] != prev[c]]
        removals += [(c, prev[c], day) for c in prev.keys() - cur.keys()]
        readds += [(c, day) for c in cur.keys() - prev.keys() if c in ever]
    ever |= cur.keys()
    prev = cur
print(f"snapshots {len(commits) // 2} | dateAdded rewrites {len(rewrites)} | removals {len(removals)} | re-adds {len(readds)}")
for r in rewrites[:10] + removals[:10] + readds[:10]:
    print("  ", r)

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
print("\n== Days from NVD publication to KEV listing, CVEs published 2021 on, by publication year (backfill excluded)")
for row in con.execute("""
    SELECT year(n.published), count(*), median(k.date_added - n.published),
           avg((k.date_added - n.published <= 7)::INT), avg((k.date_added - n.published <= 30)::INT)
    FROM kev k JOIN nvd n USING (cve)
    WHERE n.published >= DATE '2021-01-01'
      AND k.date_added NOT IN (DATE '2021-11-03', DATE '2022-03-03', DATE '2022-03-25', DATE '2022-06-08')
    GROUP BY 1 ORDER BY 1""").fetchall():
    print(f"   {row[0]} n={row[1]:4} median {row[2]:6.1f}d | within 7d {row[3]:5.1%} | within 30d {row[4]:5.1%}")
