"""Share of KEV CVEs at or above a threshold on the day before listing, against today's score."""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
CURRENT = "2026-10-14"

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
for label, start in (("2022 on", "2022-01-01"), ("v2023 era on", "2023-03-07")):
    for t in (0.10, 0.50):
        n, before, now = con.execute(f"""
            SELECT count(*), avg((b.epss >= {t})::INT), avg((c.epss >= {t})::INT)
            FROM kev k
            JOIN epss b ON b.cve = k.cve AND b.day = k.date_added - 1
            JOIN epss c ON c.cve = k.cve AND c.day = DATE '{CURRENT}'
            WHERE k.date_added BETWEEN DATE '{start}' AND DATE '2026-09-30'
              AND k.date_added NOT IN ({backfill})""").fetchone()
        print(f"{label:13} n={n} thr {t:.2f}: day before {before:.1%}, current {now:.1%}, ratio {now / before:.1f}x")
