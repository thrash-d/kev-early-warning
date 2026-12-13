"""Phase 2: cohort x era echo split, then EPSS-threshold warning skill against KEV.

Verification terms follow weather-warning practice:
  POD  probability of detection: share of KEV listings warned before listing.
  FAR  false alarm ratio: share of warnings not followed by a KEV listing within FOLLOW_UP days.
       "False" means not listed in KEV, which is not proof of no exploitation.
  Lead time: listing date minus first day EPSS >= threshold.
"""
import duckdb

THRESHOLDS = [0.01, 0.05, 0.10, 0.20, 0.50]
BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
MODEL_SWITCH_DAYS = ["2022-02-04", "2023-03-07", "2025-03-17", "2026-06-15"]
STUDY_START, STUDY_END = "2022-01-01", "2026-10-14"
FOLLOW_UP = 365
EVENT_END = "2025-10-14"  # last warning day with a full follow-up year

con = duckdb.connect("data/kev.duckdb", config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql, *p: con.execute(sql, list(p)).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
switches = ", ".join(f"DATE '{d}'" for d in MODEL_SWITCH_DAYS)
col = lambda t: f"c{int(t * 100):03d}"

print("== Echo by cohort x era: share EPSS>=0.10 at day -1 -> day +7 (n CVEs)")
for cohort, era, n, pre, post in q(f"""
    WITH a AS (
        SELECT e.cve, e.day - k.date_added AS t, e.epss, f.model AS era,
               CASE WHEN k.date_added - n.published <= 90 THEN 'a <=90d'
                    WHEN k.date_added - n.published <= 730 THEN 'b 90d-2y' ELSE 'c >2y' END AS cohort
        FROM kev_epss e JOIN kev k USING (cve) JOIN nvd n USING (cve)
        JOIN epss_files f ON f.day = k.date_added
        WHERE k.date_added NOT IN ({backfill}) AND e.day - k.date_added IN (-1, 7))
    SELECT cohort, era, count(DISTINCT cve),
           avg((epss >= 0.10)::INT) FILTER (t = -1), avg((epss >= 0.10)::INT) FILTER (t = 7)
    FROM a GROUP BY ALL HAVING count(DISTINCT cve) >= 20 ORDER BY 1, 2"""):
    print(f"  {cohort:9} {era:12} n={n:4}  {pre:6.1%} -> {post:6.1%}")

con.execute(f"""
    CREATE TABLE IF NOT EXISTS cve_cross AS
    SELECT cve, min(day) AS first_seen,
           {", ".join(f"min(day) FILTER (epss >= {t}) AS {col(t)}" for t in THRESHOLDS)}
    FROM epss GROUP BY cve
""")

print(f"\n== Warning skill, KEV listings {STUDY_START}..{STUDY_END} excluding backfill; "
      f"warnings {STUDY_START}..{EVENT_END} with {FOLLOW_UP}d follow-up")
print("  thr  | POD   | lead median [IQR] days | warnings/mo | FAR    | on model-switch days")
for t in THRESHOLDS:
    c = col(t)
    pod, med, p25, p75 = q(f"""
        SELECT avg(coalesce({c} < k.date_added, false)::INT),
               median(k.date_added - {c}) FILTER ({c} < k.date_added),
               quantile_cont(k.date_added - {c}, 0.25) FILTER ({c} < k.date_added),
               quantile_cont(k.date_added - {c}, 0.75) FILTER ({c} < k.date_added)
        FROM kev k JOIN cve_cross x USING (cve)
        WHERE k.date_added BETWEEN DATE '{STUDY_START}' AND DATE '{STUDY_END}'
          AND k.date_added NOT IN ({backfill}) AND x.first_seen < k.date_added""")[0]
    n_warn, n_hit, n_switch = q(f"""
        SELECT count(*),
               count(*) FILTER (k.date_added > x.{c} AND k.date_added <= x.{c} + {FOLLOW_UP}),
               count(*) FILTER (x.{c} IN ({switches}))
        FROM cve_cross x LEFT JOIN kev k USING (cve)
        WHERE x.{c} > x.first_seen
          AND x.{c} BETWEEN DATE '{STUDY_START}' AND DATE '{EVENT_END}'
          AND (k.date_added IS NULL OR k.date_added > x.{c})""")[0]
    months = (q(f"SELECT DATE '{EVENT_END}' - DATE '{STUDY_START}'")[0][0]) / 30.44
    print(f"  {t:4.2f} | {pod:5.1%} | {med:5.0f} [{p25:.0f}-{p75:.0f}]".ljust(42)
          + f"| {n_warn / months:11.0f} | {1 - n_hit / n_warn:6.1%} | {n_switch / n_warn:5.1%}")

print("\n== Lead time at EPSS>=0.10 by CVE age at listing (warned KEV only)")
for cohort, n, pod, med, p25, p75 in q(f"""
    SELECT CASE WHEN k.date_added - n.published <= 90 THEN 'a <=90d'
                WHEN k.date_added - n.published <= 730 THEN 'b 90d-2y' ELSE 'c >2y' END,
           count(*), avg(coalesce(c010 < k.date_added, false)::INT),
           median(k.date_added - c010) FILTER (c010 < k.date_added),
           quantile_cont(k.date_added - c010, 0.25) FILTER (c010 < k.date_added),
           quantile_cont(k.date_added - c010, 0.75) FILTER (c010 < k.date_added)
    FROM kev k JOIN cve_cross x USING (cve) JOIN nvd n USING (cve)
    WHERE k.date_added BETWEEN DATE '{STUDY_START}' AND DATE '{STUDY_END}'
      AND k.date_added NOT IN ({backfill}) AND x.first_seen < k.date_added
    GROUP BY 1 ORDER BY 1"""):
    print(f"  {cohort:9} n={n:4}  POD {pod:5.1%}  lead median {med or 0:.0f}d [{p25 or 0:.0f}-{p75 or 0:.0f}]")
