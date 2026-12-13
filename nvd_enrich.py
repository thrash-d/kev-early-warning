"""Snapshot NVD enrichment state per CVE (feeds downloaded 2026-10-15) and relate it to exploitation."""
import csv
import gzip
import json
from pathlib import Path

import duckdb

DATA = Path("data")
METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def rows():
    for f in sorted((DATA / "nvd").glob("nvdcve-2.0-*.json.gz")):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            for item in json.load(fh)["vulnerabilities"]:
                c = item["cve"]
                metrics = [m for k in METRIC_KEYS for m in c.get("metrics", {}).get(k, [])]
                nist = any(m.get("source") == "nvd@nist.gov" for m in metrics)
                other = any(m.get("source") != "nvd@nist.gov" for m in metrics)
                has_cpe = any(mt for cfg in c.get("configurations", []) for n in cfg["nodes"] for mt in n["cpeMatch"])
                yield (c["id"], c["published"][:10], c.get("lastModified", "")[:10], c.get("vulnStatus"), nist, other, has_cpe)


if __name__ == "__main__":
    tmp = DATA / "nvd_enrich.csv"
    with open(tmp, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "published", "last_modified", "status", "nist_cvss", "other_cvss", "has_cpe"])
        w.writerows(rows())
    con = duckdb.connect(str(DATA / "kev.duckdb"), config={"TimeZone": "UTC"})
    con.execute("SET enable_progress_bar = false")
    con.execute(f"CREATE OR REPLACE TABLE nvd_enrich AS SELECT * FROM read_csv('{tmp.as_posix()}', header=true, quote='\"')")
    tmp.unlink()
    q = lambda sql: con.execute(sql).fetchall()

    print("== Status of CVEs published 2024-01-01 onward")
    for r in q("""SELECT status, count(*), avg(nist_cvss::INT), avg(has_cpe::INT) FROM nvd_enrich
                  WHERE published >= DATE '2024-01-01' GROUP BY 1 ORDER BY 2 DESC"""):
        print(f"   {r[0]:22} n={r[1]:6}  NIST CVSS {r[2]:5.1%}  CPE {r[3]:5.1%}")

    groups = {
        "all CVEs": "TRUE",
        "public PoC on GitHub": "e.cve IN (SELECT cve FROM poc_repos_seen)",
        "nuclei template": "e.cve IN (SELECT cve FROM signals WHERE source = 'nuclei')",
        "in KEV": "e.cve IN (SELECT cve FROM kev)",
    }
    for lo, hi in (("2024-01-01", "2026-09-30"), ("2025-01-01", "2026-09-30")):
        print(f"\n== CVEs published {lo}..{hi}: enrichment gaps today")
        print("   group                 |      n | no CPE | no NIST CVSS | no CVSS at all | Deferred/Not Scheduled/Awaiting/Received")
        for name, cond in groups.items():
            r = q(f"""SELECT count(*), avg((NOT has_cpe)::INT), avg((NOT nist_cvss)::INT),
                             avg((NOT nist_cvss AND NOT other_cvss)::INT),
                             avg((status IN ('Deferred', 'Not Scheduled', 'Awaiting Analysis', 'Received', 'Undergoing Analysis'))::INT)
                      FROM nvd_enrich e WHERE published BETWEEN DATE '{lo}' AND DATE '{hi}' AND {cond}""")[0]
            print(f"   {name:21} | {r[0]:6} | {r[1]:6.1%} | {r[2]:12.1%} | {r[3]:14.1%} | {r[4]:6.1%}")

    print("\n== Exploited-but-unenriched list size: KEV or 2nd-owner PoC, published 2025+, no CPE today")
    print("  ", q("""
        WITH o2 AS (SELECT cve FROM (SELECT p.cve, count(DISTINCT p.owner) n FROM poc_repos_seen p WHERE NOT p.fork GROUP BY 1) WHERE n >= 2)
        SELECT count(*) FILTER (cve IN (SELECT cve FROM kev)),
               count(*) FILTER (cve IN (SELECT cve FROM o2)),
               count(*) FILTER (cve IN (SELECT cve FROM kev) OR cve IN (SELECT cve FROM o2))
        FROM nvd_enrich WHERE published >= DATE '2025-01-01' AND NOT has_cpe""")[0], "(KEV, 2nd-owner PoC, either)")
