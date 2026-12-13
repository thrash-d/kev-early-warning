"""Replicate Barracuda's KEV-gap figures: EPSS >= 0.10 before vs after KEV listing.

Barracuda (2026-07-24): KEV additions since 2023, ~740 CVEs.
EPSS first 19%, KEV first 57%, never 23%, mean lead 201 days.
"""
import duckdb

WINDOW_END = "2026-07-23"  # day before Barracuda published

con = duckdb.connect("data/kev.duckdb", config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
con.execute("""
    CREATE TABLE IF NOT EXISTS kev_epss AS
    SELECT e.* FROM epss e JOIN kev k USING (cve) ORDER BY cve, day
""")

# Barracuda does not state a CVE-age filter, so test none and the two plausible ones.
for published_since in [None, "2022-01-01", "2023-01-01"]:
    age_filter = f"AND n.published >= DATE '{published_since}'" if published_since else ""
    n, epss_first, kev_first, never, mean_lead, median_lead = con.execute(f"""
        WITH c AS (
            SELECT k.cve, k.date_added,
                   min(e.day) FILTER (e.epss >= 0.10 AND e.day <= DATE '{WINDOW_END}') AS fc
            FROM kev k JOIN nvd n USING (cve) LEFT JOIN kev_epss e USING (cve)
            WHERE k.date_added BETWEEN DATE '2023-01-01' AND DATE '{WINDOW_END}' {age_filter}
            GROUP BY ALL)
        SELECT count(*),
               count(*) FILTER (fc < date_added) / count(*),
               count(*) FILTER (fc >= date_added) / count(*),
               count(*) FILTER (fc IS NULL) / count(*),
               avg(date_added - fc) FILTER (fc < date_added),
               median(date_added - fc) FILTER (fc < date_added)
        FROM c
    """).fetchone()
    print(f"published since {published_since}: n={n} EPSS first {epss_first:.1%}, KEV first {kev_first:.1%}, "
          f"never {never:.1%}, lead mean {mean_lead:.0f}d, median {median_lead:.0f}d")

print("KEV CVEs with no EPSS history:",
      con.execute("SELECT cve, date_added FROM kev WHERE cve NOT IN (SELECT DISTINCT cve FROM kev_epss)").fetchall())
