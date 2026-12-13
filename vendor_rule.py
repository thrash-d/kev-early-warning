"""Where the live-watch rule works: precision of "first nuclei template or first 2nd-owner PoC" by CVE attribute.

Same window, age limit and outcome as the precision table in honeypot.py. Run honeypot.py first;
it builds the circl table.
"""
import csv

import duckdb

PUB_START, END = "2024-11-01", "2026-04-14"

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()

con.execute(f"""
    CREATE TEMP TABLE alerts AS
    WITH o2 AS (SELECT cve, cr AS fs, 'poc' AS kind FROM (
                    SELECT *, row_number() OVER (PARTITION BY cve ORDER BY cr) rn FROM (
                        SELECT p.cve, p.owner, min(p.created) cr FROM poc_repos_seen p JOIN nvd n USING (cve)
                        WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2)) WHERE rn = 2),
         nu AS (SELECT cve, min(first_seen)::DATE AS fs, 'nuclei' AS kind FROM signals WHERE source = 'nuclei' GROUP BY cve),
         s AS (SELECT cve, fs, kind FROM (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY fs, kind) rn
                                          FROM (SELECT * FROM o2 UNION ALL SELECT * FROM nu)) WHERE rn = 1),
         attacked AS (SELECT cve, min(first_ts)::DATE AS d FROM circl
                      WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot' GROUP BY cve),
         outcome AS (SELECT cve, min(d) AS d FROM (SELECT cve, date_added AS d FROM kev UNION ALL
                                                   SELECT * FROM attacked) GROUP BY cve)
    SELECT s.*, n.cpe_vendor, n.attack_vector, n.cwe, n.cvss31,
           coalesce(o.d > s.fs AND o.d <= s.fs + 180, false) AS hit
    FROM s JOIN nvd n USING (cve) LEFT JOIN outcome o USING (cve)
    WHERE s.fs BETWEEN DATE '{PUB_START}' AND DATE '{END}' AND s.fs - n.published BETWEEN 0 AND 90
      AND (o.d IS NULL OR o.d > s.fs)
""")
months = q(f"SELECT (DATE '{END}' - DATE '{PUB_START}') / 30.44")[0][0]
n, p = q("SELECT count(*), avg(hit::INT) FROM alerts")[0]
print(f"Rule alerts {PUB_START} to {END}: {n} ({n / months:.1f}/month), precision KEV or honeypot {p:.1%}")


chart_rows = []  # viz/where_rule.csv, read by post_charts.py


def table(title, expr, min_n=10, limit=25):
    print(f"\n== {title}: alerts, hits, precision (groups with at least {min_n} alerts)")
    for g, cnt, hits in q(f"""SELECT {expr} AS g, count(*), sum(hit::INT) FROM alerts GROUP BY 1
                              HAVING count(*) >= {min_n} ORDER BY sum(hit::INT)::DOUBLE / count(*) DESC, 2 DESC
                              LIMIT {limit}"""):
        print(f"   {g!s:28} {cnt:4} {hits:4} {hits / cnt:6.1%}")
        chart_rows.append((title, g, cnt, hits))


table("First signal", "kind")
table("NVD attack vector", "coalesce(attack_vector, '(none)')")
table("CPE in NVD", "CASE WHEN cpe_vendor IS NULL THEN 'no CPE' ELSE 'has CPE' END")
table("CVSS 3.1 band", """CASE WHEN cvss31 IS NULL THEN '(none)' WHEN cvss31 >= 9 THEN '9-10'
                              WHEN cvss31 >= 7 THEN '7-8.9' ELSE 'under 7' END""")
table("CWE", "coalesce(cwe, '(none)')", min_n=15)
table("CVSS band by half of the window", """CASE WHEN fs < DATE '2025-08-01' THEN '1st' ELSE '2nd' END || ' half, ' ||
      CASE WHEN cvss31 >= 9 THEN '9-10' WHEN cvss31 >= 7 THEN '7-8.9' ELSE 'under 7 or none' END""")
table("CVSS 3.1 at least 7, or none, and not XSS", """coalesce(cvss31, 10) >= 7 AND coalesce(cwe, '') <> 'CWE-79'""", min_n=1)

with open("viz/where_rule.csv", "w", newline="", encoding="utf-8") as fh:
    csv.writer(fh).writerows([("split", "group", "alerts", "hits"), ("All", "all", n, round(p * n))] + chart_rows)
