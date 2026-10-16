"""How the v2026.06.15 model (probably EPSS v5) scores fresh CVEs, and whether it still reacts to exploit code.

Prompted by the live watch's EPSS arm, which fired far below its study baseline.
"""
import duckdb

SWITCH = "2026-06-15"
DAYS = ["2026-05-01", "2026-06-14", "2026-06-15", "2026-07-15", "2026-08-15", "2026-09-15", "2026-10-14"]

con = duckdb.connect("data/kev.duckdb", read_only=True)
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()

print("== Daily snapshot: model, CVEs scored, >= 0.10, >= 0.50, fresh (<= 90 days) CVEs >= 0.10, fresh CVEs scored")
for d in DAYS:
    print(f"   {d}", q(f"""
        SELECT f.model, count(*), count(*) FILTER (epss >= 0.10), count(*) FILTER (epss >= 0.50),
               count(*) FILTER (epss >= 0.10 AND e.day - n.published <= 90), count(*) FILTER (e.day - n.published <= 90)
        FROM epss e JOIN epss_files f USING (day) LEFT JOIN nvd n USING (cve)
        WHERE e.day = DATE '{d}' GROUP BY 1""")[0])

print("\n== By publication month: CVEs, reaching >= 0.10 within 30 days, median score at age 14 days")
for row in q("""
    WITH n AS (SELECT cve, published FROM nvd WHERE published BETWEEN DATE '2025-06-01' AND DATE '2026-08-31')
    SELECT strftime(n.published, '%Y-%m'), count(DISTINCT n.cve),
           count(DISTINCT e.cve) FILTER (e.epss >= 0.10 AND e.day <= n.published + 30),
           median(e.epss) FILTER (e.day = n.published + 14)
    FROM n LEFT JOIN epss e ON e.cve = n.cve AND e.day BETWEEN n.published AND n.published + 30
    GROUP BY 1 ORDER BY 1"""):
    print("  ", row)

print("\n== Fresh CVEs with a first nuclei template, by template month:"
      " n, median EPSS day -1, median day +14, share >= 0.10 on day +14")
con.execute("""
    CREATE TEMP TABLE tmpl AS
    SELECT cve, min(timezone('UTC', first_seen))::DATE AS fs FROM signals WHERE source = 'nuclei' GROUP BY cve
""")
for row in q(f"""
    SELECT strftime(s.fs, '%Y-%m'), count(*), median(b.epss), median(a.epss), avg((a.epss >= 0.10)::INT)
    FROM tmpl s JOIN nvd n USING (cve)
    JOIN epss b ON b.cve = s.cve AND b.day = s.fs - 1
    JOIN epss a ON a.cve = s.cve AND a.day = s.fs + 14
    WHERE s.fs BETWEEN DATE '2025-06-01' AND DATE '2026-09-30' AND s.fs - n.published BETWEEN 0 AND 90
      AND NOT (DATE '{SWITCH}' BETWEEN s.fs - 1 AND s.fs + 14)
    GROUP BY 1 ORDER BY 1"""):
    print("  ", row)
