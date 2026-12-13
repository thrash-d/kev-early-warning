"""Lead time, misses, and sensitivity for the 2nd-independent-owner PoC rule.

Uses poc_repos_seen from robustness.py (current snapshot plus weekly history).
"""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
MODEL_SWITCH_DAYS = ["2022-02-04", "2023-03-07", "2025-03-17", "2026-06-15"]
KEV_START, KEV_END = "2022-01-01", "2026-10-14"
SIGNAL_START, DATA_END = "2022-01-01", "2026-10-14"

con = duckdb.connect("data/kev.duckdb", config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
switches = ", ".join(f"DATE '{d}'" for d in MODEL_SWITCH_DAYS)

# owner2 and the fresh-KEV filter duplicated in hn_eval.py; owner2 also in ssvc_eval.py. Change all together.
con.execute("""
    CREATE OR REPLACE TEMP TABLE owner2 AS
    WITH clean AS (SELECT p.cve, p.owner, min(p.created) AS created FROM poc_repos_seen p JOIN nvd n USING (cve)
                   WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2),
         ranked AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY created) AS rn FROM clean)
    SELECT cve, created AS fs FROM ranked WHERE rn = 2
""")
con.execute("CREATE OR REPLACE TEMP TABLE anypoc AS SELECT cve, min(created) AS fs FROM poc_repos_seen GROUP BY cve")
con.execute("CREATE OR REPLACE TEMP TABLE epss10 AS SELECT cve, c010 AS fs FROM cve_cross WHERE c010 > first_seen")


def fresh_kev(max_age):
    return f"""(SELECT k.*, n.attack_vector, n.cwe, k.date_added - n.published AS age FROM kev k JOIN nvd n USING (cve)
               WHERE k.date_added BETWEEN DATE '{KEV_START}' AND DATE '{KEV_END}' AND k.date_added NOT IN ({backfill})
                 AND k.date_added - n.published <= {max_age})"""


print("== Lead time before KEV listing, fresh (<=90d) KEV CVEs warned at least 1 day early")
for name in ("owner2", "anypoc", "epss10"):
    print(f"  {name:7}", q(f"""
        SELECT count(*), median(k.date_added - s.fs), quantile_cont(k.date_added - s.fs, 0.25),
               quantile_cont(k.date_added - s.fs, 0.75), avg((k.date_added - s.fs >= 7)::INT)
        FROM {fresh_kev(90)} k JOIN {name} s USING (cve) WHERE s.fs < k.date_added""")[0],
          "(n, median d, p25, p75, share >=7d early)")

print("\n== Deployable rule: alert when 2nd owner appears and CVE is <= 90 days old on that day")
for follow in (90, 180, 365):
    end = f"DATE '{DATA_END}' - {follow}"
    n, hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + {follow})
        FROM owner2 s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{SIGNAL_START}' AND {end} AND s.fs - n.published <= 90
          AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    months = q(f"SELECT ({end}) - DATE '{SIGNAL_START}'")[0][0] / 30.44
    e_n, e_hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + {follow})
        FROM epss10 s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{SIGNAL_START}' AND {end} AND s.fs - n.published <= 90 AND s.fs NOT IN ({switches})
          AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    print(f"  follow-up {follow:3}d | owner2: {n / months:5.1f}/mo precision {hits / n:6.2%} "
          f"| EPSS>=0.10 same age rule: {e_n / months:6.1f}/mo precision {e_hits / e_n:6.2%}")

print("\n== Sensitivity of fresh POD to the freshness cutoff")
for age in (30, 90, 180, 365):
    row = q(f"""SELECT count(*),
                   avg(coalesce(o.fs < k.date_added, false)::INT), avg(coalesce(a.fs < k.date_added, false)::INT),
                   avg(coalesce(e.fs < k.date_added, false)::INT)
                FROM {fresh_kev(age)} k LEFT JOIN owner2 o USING (cve) LEFT JOIN anypoc a USING (cve)
                LEFT JOIN epss10 e USING (cve)""")[0]
    print(f"  age <= {age:3}d: n={row[0]:4} | owner2 {row[1]:5.1%} | any PoC {row[2]:5.1%} | EPSS>=0.10 {row[3]:5.1%}")

print("\n== Who gets an early warning? Fresh KEV CVEs by attribute (early = any PoC or nuclei or Metasploit >= 1d before)")
con.execute(f"""
    CREATE OR REPLACE TEMP TABLE early AS
    SELECT k.cve, k.vendor, k.attack_vector, k.cwe, k.ransomware,
           coalesce(min(s.fs) < k.date_added, false) AS warned
    FROM {fresh_kev(90)} k LEFT JOIN (
        SELECT cve, fs FROM anypoc UNION ALL
        SELECT cve, min(first_seen)::DATE FROM signals WHERE source IN ('nuclei', 'metasploit') GROUP BY cve) s USING (cve)
    GROUP BY k.cve, k.vendor, k.attack_vector, k.cwe, k.ransomware, k.date_added
""")
for col, limit in (("vendor", 12), ("attack_vector", 5), ("cwe", 10), ("ransomware", 3)):
    print(f"  -- by {col}")
    for val, n, warned in q(f"""SELECT {col}, count(*), avg(warned::INT) FROM early GROUP BY 1
                                ORDER BY 2 DESC LIMIT {limit}"""):
        print(f"     {str(val):32} n={n:4} warned {warned:5.1%}")

print("\n== Vendor-disclosed zero-days (Project Zero sheet or MSRC Exploited:Yes) against other fresh KEV CVEs")
con.execute("CREATE OR REPLACE TEMP TABLE zeroday AS SELECT DISTINCT cve FROM signals WHERE source IN ('p0_itw', 'msrc_itw')")
for label, op in (("zero-days", "IN"), ("all other", "NOT IN")):
    row = q(f"""SELECT count(*),
                   avg(coalesce(o.fs < k.date_added, false)::INT), avg(coalesce(a.fs < k.date_added, false)::INT),
                   avg(coalesce(e.fs < k.date_added, false)::INT)
                FROM {fresh_kev(90)} k LEFT JOIN owner2 o USING (cve) LEFT JOIN anypoc a USING (cve)
                LEFT JOIN epss10 e USING (cve) WHERE k.cve {op} (SELECT cve FROM zeroday)""")[0]
    print(f"  {label:9}: n={row[0]:4} | owner2 {row[1]:5.1%} | any PoC {row[2]:5.1%} | EPSS>=0.10 {row[3]:5.1%}")

print("\n== Bulk-owner filter: drop a clean repo when its owner made clean repos for 20+ CVEs in the trailing 30 days")
con.execute("""
    CREATE OR REPLACE TEMP TABLE bulk AS
    WITH clean AS (SELECT p.* FROM poc_repos_seen p JOIN nvd n USING (cve) WHERE NOT p.fork AND p.created >= n.published)
    SELECT a.owner, a.created FROM (SELECT DISTINCT owner, created FROM clean) a
    JOIN clean b ON b.owner = a.owner AND b.created BETWEEN a.created - 30 AND a.created
    GROUP BY a.owner, a.created HAVING count(DISTINCT b.cve) >= 20
""")
con.execute("""
    CREATE OR REPLACE TEMP TABLE owner2_nobulk AS
    WITH clean AS (SELECT p.cve, p.owner, min(p.created) AS created FROM poc_repos_seen p JOIN nvd n USING (cve)
                   WHERE NOT p.fork AND p.created >= n.published
                     AND NOT EXISTS (SELECT 1 FROM bulk b WHERE b.owner = p.owner AND b.created = p.created)
                   GROUP BY 1, 2),
         ranked AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY created) AS rn FROM clean)
    SELECT cve, created AS fs FROM ranked WHERE rn = 2
""")
print(f"  bulk owners: {q('SELECT count(DISTINCT owner) FROM bulk')[0][0]}")
for name in ("owner2", "owner2_nobulk"):
    pod = q(f"SELECT avg(coalesce(s.fs < k.date_added, false)::INT) FROM {fresh_kev(90)} k LEFT JOIN {name} s USING (cve)")[0][0]
    n, hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + 365)
        FROM {name} s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{SIGNAL_START}' AND DATE '{DATA_END}' - 365 AND s.fs - n.published <= 90
          AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    print(f"  {name:13}: fresh POD {pod:5.1%} | deployable precision, 365d {hits / n:6.2%}")
