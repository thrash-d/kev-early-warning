"""Hacker News first mentions as an early-warning signal against KEV listing, alone and combined with the 2nd-owner rule.

Run after rigor.py's inputs exist (signals, poc_repos_seen, cve_cross).
"""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
KEV_START, KEV_END = "2022-01-01", "2026-10-14"
SIGNAL_START, FOLLOW_UP = "2022-01-01", 365
SIGNAL_END = "2025-10-14"

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
months = q(f"SELECT DATE '{SIGNAL_END}' - DATE '{SIGNAL_START}'")[0][0] / 30.44

# owner2 and the fresh-KEV filter duplicated in rigor.py; owner2 also in ssvc_eval.py. Change all together.
con.execute("""
    CREATE TEMP TABLE owner2 AS
    WITH clean AS (SELECT p.cve, p.owner, min(p.created) AS created FROM poc_repos_seen p JOIN nvd n USING (cve)
                   WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2),
         ranked AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY created) AS rn FROM clean)
    SELECT cve, created AS fs FROM ranked WHERE rn = 2""")
con.execute("CREATE TEMP TABLE hn AS SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source = 'hn' GROUP BY cve")
con.execute("CREATE TEMP TABLE either AS SELECT cve, min(fs) AS fs FROM (SELECT * FROM owner2 UNION ALL SELECT * FROM hn) GROUP BY cve")
con.execute("""CREATE TEMP TABLE zeroday AS SELECT DISTINCT cve FROM signals WHERE source IN ('p0_itw', 'msrc_itw')""")
con.execute(f"""
    CREATE TEMP TABLE fresh AS
    SELECT k.cve, k.date_added FROM kev k JOIN nvd n USING (cve)
    WHERE k.date_added BETWEEN DATE '{KEV_START}' AND DATE '{KEV_END}' AND k.date_added NOT IN ({backfill})
      AND k.date_added - n.published <= 90""")

print("== HN first mention against fresh KEV listing (before, same day, after, median lead when before)")
for label, where in (("all fresh", "TRUE"), ("no vendor zero-days", "f.cve NOT IN (SELECT cve FROM zeroday)")):
    print(f"   {label:20}", q(f"""
        SELECT count(*), avg(coalesce(h.fs < f.date_added, false)::INT), avg(coalesce(h.fs = f.date_added, false)::INT),
               avg(coalesce(h.fs > f.date_added, false)::INT), median(f.date_added - h.fs) FILTER (h.fs < f.date_added)
        FROM fresh f LEFT JOIN hn h USING (cve) WHERE {where}""")[0])

print("\n== Overlap with the 2nd-owner rule, fresh KEV (both, owner2 only, HN only)")
print("  ", q("""
    SELECT avg((coalesce(o.fs < f.date_added, false) AND coalesce(h.fs < f.date_added, false))::INT),
           avg((coalesce(o.fs < f.date_added, false) AND NOT coalesce(h.fs < f.date_added, false))::INT),
           avg((NOT coalesce(o.fs < f.date_added, false) AND coalesce(h.fs < f.date_added, false))::INT)
    FROM fresh f LEFT JOIN owner2 o USING (cve) LEFT JOIN hn h USING (cve)""")[0])

print(f"\n== Deployable rules: CVE at most 90 days old at signal, {FOLLOW_UP}-day follow-up")
for name in ("hn", "owner2", "either"):
    n, hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + {FOLLOW_UP})
        FROM {name} s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{SIGNAL_START}' AND DATE '{SIGNAL_END}' AND s.fs - n.published <= 90
          AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    pod = q(f"SELECT avg(coalesce(s.fs < f.date_added, false)::INT) FROM fresh f LEFT JOIN {name} s USING (cve)")[0][0]
    print(f"   {name:7} {n / months:5.1f}/mo precision {hits / n:6.2%} fresh POD {pod:5.1%}")
