"""Does EPSS react to PoC repos that were later deleted (a proxy for fake or junk PoCs)?

Deleted is not the same as fake: some real PoCs are taken down. Treat the deleted-only group as enriched for junk.
"""
import duckdb

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()

con.execute("""
    CREATE TEMP TABLE poc_cve AS
    WITH r AS (
        SELECT h.cve, h.full_name, h.created,
               EXISTS (SELECT 1 FROM poc_repos p WHERE p.cve = h.cve AND p.full_name = h.full_name) AS survives
        FROM poc_repos_seen h JOIN nvd n USING (cve)
        WHERE NOT h.fork AND h.created >= n.published AND n.published >= DATE '2022-01-01')
    SELECT cve, min(created) AS first_poc, count(*) AS repos, bool_or(survives) AS any_survives
    FROM r GROUP BY cve
    HAVING min(created) BETWEEN DATE '2022-01-01' AND DATE '2026-08-31'
""")

print("== EPSS before vs after the first PoC repo, by whether any PoC repo survives today")
print("   group              |    n | median EPSS day-1 | day+7 | day+30 | share rising >=2x by day+30 | share >=0.10 day+30 | KEV within 365d")
for label, cond in (("deleted-only PoCs", "NOT any_survives"), ("surviving PoC", "any_survives"),
                    ("deleted-only, 1 repo", "NOT any_survives AND repos = 1"), ("surviving, 1 repo", "any_survives AND repos = 1")):
    r = q(f"""
        SELECT count(*), median(b.epss), median(w.epss), median(a.epss),
               avg((a.epss >= 2 * b.epss)::INT), avg((a.epss >= 0.10)::INT),
               avg(coalesce(k.date_added > p.first_poc AND k.date_added <= p.first_poc + 365, false)::INT)
        FROM poc_cve p
        JOIN epss b ON b.cve = p.cve AND b.day = p.first_poc - 1
        JOIN epss w ON w.cve = p.cve AND w.day = p.first_poc + 7
        JOIN epss a ON a.cve = p.cve AND a.day = p.first_poc + 30
        LEFT JOIN kev k ON k.cve = p.cve
        WHERE {cond} AND p.first_poc + 30 NOT IN (DATE '2023-03-07', DATE '2025-03-17', DATE '2026-06-15')
          AND NOT (DATE '2023-03-07' BETWEEN p.first_poc AND p.first_poc + 30)
          AND NOT (DATE '2025-03-17' BETWEEN p.first_poc AND p.first_poc + 30)
          AND NOT (DATE '2026-06-15' BETWEEN p.first_poc AND p.first_poc + 30)""")[0]
    print(f"   {label:20} | {r[0]:4} | {r[1]:17.4f} | {r[2]:.4f} | {r[3]:.4f} | {r[4]:27.1%} | {r[5]:19.1%} | {r[6]:.1%}")

print("\n== Control: CVEs with no PoC repo ever, same publication window, EPSS 30 days apart at matched ages")
print("  ", q("""
    WITH c AS (SELECT n.cve, n.published + 14 AS t FROM nvd n
               WHERE n.published BETWEEN DATE '2022-01-01' AND DATE '2026-08-01'
                 AND n.cve NOT IN (SELECT cve FROM poc_repos_seen) AND hash(n.cve) % 20 = 0)
    SELECT count(*), median(b.epss), median(a.epss), avg((a.epss >= 2 * b.epss)::INT)
    FROM c JOIN epss b ON b.cve = c.cve AND b.day = c.t - 1 JOIN epss a ON a.cve = c.cve AND a.day = c.t + 30
    WHERE NOT (DATE '2023-03-07' BETWEEN c.t - 1 AND c.t + 30) AND NOT (DATE '2025-03-17' BETWEEN c.t - 1 AND c.t + 30)
      AND NOT (DATE '2026-06-15' BETWEEN c.t - 1 AND c.t + 30)""")[0], "(n, median day-1, median day+30, share rising >=2x)")

print("\n== Share rising >=2x within 30 days, by year of first PoC: deleted-only vs surviving")
for yr, grp, n, rise in q("""
    SELECT year(p.first_poc), CASE WHEN p.any_survives THEN 'surviving' ELSE 'deleted-only' END, count(*),
           avg((a.epss >= 2 * b.epss)::INT)
    FROM poc_cve p
    JOIN epss b ON b.cve = p.cve AND b.day = p.first_poc - 1
    JOIN epss a ON a.cve = p.cve AND a.day = p.first_poc + 30
    WHERE NOT (DATE '2023-03-07' BETWEEN p.first_poc AND p.first_poc + 30)
      AND NOT (DATE '2025-03-17' BETWEEN p.first_poc AND p.first_poc + 30)
      AND NOT (DATE '2026-06-15' BETWEEN p.first_poc AND p.first_poc + 30)
    GROUP BY ALL ORDER BY 1, 2"""):
    print(f"   {yr} {grp:12} n={n:5} rising {rise:6.1%}")

print("\n== Live-Hack-CVE placeholder wave")
print("  ", q("""
    SELECT count(DISTINCT cve), min(created), max(created),
           count(DISTINCT cve) FILTER (EXISTS (SELECT 1 FROM poc_repos p WHERE p.cve = h.cve AND p.full_name = h.full_name))
    FROM poc_repos_seen h WHERE owner = 'Live-Hack-CVE'""")[0], "(CVEs, first repo, last repo, CVEs with a surviving repo)")
print("  ", q("""
    SELECT count(*), count(*) FILTER (NOT any_survives) FROM poc_cve
    WHERE cve IN (SELECT cve FROM poc_repos_seen WHERE owner = 'Live-Hack-CVE')""")[0],
      "(in the analysis set above, deleted-only)")
