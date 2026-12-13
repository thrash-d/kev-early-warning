"""Monthly point-in-time check of EPSS against KEV listings in the following 30 days.

EPSS estimates exploitation activity, not KEV listing, so absolute calibration against KEV is not expected.
The question is whether ranking skill or the observed/expected ratio shifted as CVE volume grew.
"""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)

rows = con.execute(f"""
    WITH snap AS (
        SELECT e.day, e.cve, e.epss,
               rank() OVER (PARTITION BY e.day ORDER BY e.epss DESC) AS rk,
               count(*) OVER (PARTITION BY e.day) AS n
        FROM epss e
        WHERE day(e.day) = 1 AND e.day BETWEEN DATE '2022-01-01' AND DATE '2026-09-01'),
    lab AS (
        SELECT s.*, k.date_added,
               (k.date_added > s.day AND k.date_added <= s.day + 30 AND k.date_added NOT IN ({backfill})) AS hit
        FROM snap s LEFT JOIN kev k USING (cve)
        WHERE k.date_added IS NULL OR k.date_added > s.day)
    SELECT day, max(n) AS scored, sum(epss) AS expected, count(*) FILTER (hit) AS kev_next30,
           count(*) FILTER (hit AND rk <= n * 0.01) AS in_top1,
           count(*) FILTER (hit AND rk <= n * 0.05) AS in_top5,
           count(*) FILTER (hit AND epss >= 0.10) AS above_010,
           count(*) FILTER (epss >= 0.10) AS n_above_010
    FROM lab GROUP BY day ORDER BY day
""").fetchall()

print("month   | scored | sum EPSS | KEV next 30d | recall top1% | top5% | >=0.10 | precision >=0.10")
by_year = {}
for day, scored, expected, hits, t1, t5, a10, n10 in rows:
    print(f"{day:%Y-%m} | {scored:6} | {expected:8.0f} | {hits:12} | {t1 / hits if hits else 0:12.0%} | "
          f"{t5 / hits if hits else 0:5.0%} | {a10 / hits if hits else 0:6.0%} | {a10 / n10:.2%}")
    y = by_year.setdefault(day.year, [0, 0, 0, 0, 0, 0])
    for i, v in enumerate((hits, t1, t5, a10, n10, scored)):
        y[i] += v

print("\nyear | months scored (avg CVEs) | KEV next 30d | recall top1% | top5% | >=0.10 | precision >=0.10")
for y, (hits, t1, t5, a10, n10, scored) in sorted(by_year.items()):
    months = sum(1 for r in rows if r[0].year == y)
    print(f"{y} | {scored / months:8.0f} | {hits:5} | {t1 / hits:6.1%} | {t5 / hits:6.1%} | {a10 / hits:6.1%} | {a10 / n10:.3%}")
