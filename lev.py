"""NIST CSWP 41 LEV and LEV2 from the daily EPSS archive, with a held-out check against later KEV listings.

LEV  = 1 - prod over 30-day windows (1 - EPSS on the window's first day)
LEV2 = 1 - prod over days (1 - EPSS / 30)
Both use scores on or before CUTOFF. Missing archive days are skipped.
"""
import duckdb

CUTOFF, FOLLOW_END = "2025-10-14", "2026-10-14"
BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]

con = duckdb.connect("data/kev.duckdb", config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)

con.execute(f"""
    CREATE OR REPLACE TABLE lev AS
    WITH s AS (
        SELECT e.cve, e.day, e.epss, min(e.day) OVER (PARTITION BY e.cve) AS first_day
        FROM epss e WHERE e.day <= DATE '{CUTOFF}')
    SELECT cve,
           1 - exp(sum(ln(1 - least(epss, 0.999999))) FILTER ((day - first_day) % 30 = 0)) AS lev,
           1 - exp(sum(ln(1 - epss / 30))) AS lev2
    FROM s GROUP BY cve
""")

print(f"== LEV as of {CUTOFF}: coverage of KEV entries listed by then")
for t in (0.1, 0.5, 0.9):
    print(f"   threshold {t}:", q(f"""
        SELECT count(*), avg((l.lev >= {t})::INT), avg((l.lev2 >= {t})::INT)
        FROM kev k JOIN lev l USING (cve) WHERE k.date_added <= DATE '{CUTOFF}'""")[0], "(n KEV, share LEV>=t, share LEV2>=t)")

print(f"\n== Held-out: CVEs not in KEV at {CUTOFF}, by LEV band. Share added to KEV by {FOLLOW_END} (backfill excluded)")
print("   band          | LEV n   | later KEV | LEV2 n  | later KEV")
bands = [(0, 0.01), (0.01, 0.1), (0.1, 0.5), (0.5, 0.9), (0.9, 1.01)]
for lo, hi in bands:
    r = q(f"""
        WITH c AS (SELECT l.*, k.date_added FROM lev l LEFT JOIN kev k USING (cve)
                   WHERE k.date_added IS NULL OR k.date_added > DATE '{CUTOFF}')
        SELECT count(*) FILTER (lev >= {lo} AND lev < {hi}),
               avg(coalesce(date_added <= DATE '{FOLLOW_END}' AND date_added NOT IN ({backfill}), false)::INT) FILTER (lev >= {lo} AND lev < {hi}),
               count(*) FILTER (lev2 >= {lo} AND lev2 < {hi}),
               avg(coalesce(date_added <= DATE '{FOLLOW_END}' AND date_added NOT IN ({backfill}), false)::INT) FILTER (lev2 >= {lo} AND lev2 < {hi})
        FROM c""")[0]
    print(f"   [{lo:4}, {hi:4}) | {r[0]:7} | {r[1] or 0:8.3%} | {r[2]:7} | {r[3] or 0:8.3%}")

print("\n== Expected vs evidenced exploitation (NIST: sum of LEV estimates the count of exploited CVEs)")
print("  ", q(f"""
    SELECT round(sum(lev)), round(sum(lev2)),
           (SELECT count(*) FROM kev WHERE date_added <= DATE '{CUTOFF}'),
           (SELECT count(DISTINCT cve) FROM signals WHERE source IN ('msrc_itw', 'p0_itw') AND first_seen::DATE <= DATE '{CUTOFF}')
    FROM lev"""), "(sum LEV, sum LEV2, KEV entries, vendor/P0 exploited flags)")
