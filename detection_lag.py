"""Test whether Shadowserver honeypot first sightings track detection-rule dates rather than first attacks.

Shadowserver tags a honeypot event with a CVE only after it writes a detection rule, and tags are not
retroactive. Suppose rules come from public exploit code. Then first sightings almost always follow a
public exploit and cluster shortly after it. They also arrive in same-day batches across unrelated CVEs.
Run after honeypot.py and robustness.py.
"""
import duckdb

PUB_START = "2024-11-01"

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()

con.execute(f"""
    CREATE TEMP TABLE att AS
    SELECT c.cve, min(c.first_ts)::DATE AS ad, n.published
    FROM circl c JOIN nvd n USING (cve)
    WHERE c.type = 'exploited' AND c.source_family = 'shadowserver_honeypot' AND n.published >= DATE '{PUB_START}'
    GROUP BY c.cve, n.published""")
con.execute("""
    CREATE TEMP TABLE pub_exploit AS
    SELECT cve, min(fs) AS fs FROM (
        SELECT cve, min(created) AS fs FROM poc_repos_seen GROUP BY cve
        UNION ALL
        SELECT cve, min(first_seen)::DATE FROM signals WHERE source IN ('nuclei', 'metasploit', 'exploitdb') GROUP BY cve)
    GROUP BY cve""")

n = q("SELECT count(*) FROM att")[0][0]
print(f"honeypot-exploited CVEs published since {PUB_START}: {n}")

print("\n== 1. Public exploit (PoC, nuclei, Metasploit, Exploit-DB) relative to first sighting")
print(q("""SELECT avg(coalesce(p.fs < a.ad, false)::INT), avg(coalesce(p.fs = a.ad, false)::INT),
                  avg(coalesce(p.fs > a.ad, false)::INT), avg((p.fs IS NULL)::INT)
           FROM att a LEFT JOIN pub_exploit p USING (cve)"""), "(before, same day, after, never)")

print("\n== 2. Days from first public exploit to first sighting, CVEs with an exploit first")
for row in q("""SELECT CASE WHEN d <= 7 THEN 'a 0-7' WHEN d <= 30 THEN 'b 8-30' WHEN d <= 90 THEN 'c 31-90'
                            ELSE 'd >90' END b, count(*), round(100.0 * count(*) / sum(count(*)) OVER (), 1)
                 FROM (SELECT a.ad - p.fs AS d FROM att a JOIN pub_exploit p USING (cve) WHERE p.fs <= a.ad)
                 GROUP BY 1 ORDER BY 1"""):
    print("  ", row)
print("   same for nuclei only:", q("""
    SELECT count(*), median(a.ad - s.fs), avg((a.ad - s.fs <= 14)::INT)
    FROM att a JOIN (SELECT cve, min(first_seen)::DATE fs FROM signals WHERE source = 'nuclei' GROUP BY cve) s USING (cve)
    WHERE s.fs <= a.ad""")[0], "(n, median gap days, share within 14 days)")

print("\n== 3. Same-day batches: first sightings per day, all honeypot CVEs first seen after ingest start")
batch = q("""
    WITH f AS (SELECT cve, min(first_ts)::DATE d FROM circl
               WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot' GROUP BY cve
               HAVING min(first_ts)::DATE > DATE '2024-10-31')
    SELECT d, count(*) FROM f GROUP BY d ORDER BY 2 DESC""")
total = sum(c for _, c in batch)
print(f"   days with a first sighting: {len(batch)}, CVEs: {total}")
print("   largest days:", [(str(d), c) for d, c in batch[:8]])
print(f"   share of CVEs first seen on a day with 5+ new CVEs: {sum(c for _, c in batch if c >= 5) / total:.1%}")
print("   old CVEs (published before 2024) in batches of 5+:", q("""
    WITH f AS (SELECT cve, min(first_ts)::DATE d FROM circl
               WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot' GROUP BY cve
               HAVING min(first_ts)::DATE > DATE '2024-10-31'),
         big AS (SELECT d FROM f GROUP BY d HAVING count(*) >= 5)
    SELECT count(*), count(*) FILTER (n.published < DATE '2024-01-01')
    FROM f JOIN big USING (d) JOIN nvd n USING (cve)""")[0], "(CVEs, of which published before 2024)")

print("\n== 4. Median days from publication, per signal, for the same CVEs")
for name, src in (("first sighting", "(SELECT cve, ad AS fs FROM att)"), ("public exploit", "pub_exploit"),
                  ("KEV", "(SELECT cve, date_added AS fs FROM kev)")):
    print(f"   {name:15}", q(f"SELECT count(*), median(s.fs - a.published) FROM att a JOIN {src} s USING (cve)")[0])

print("\n== 5. Study CVEs first seen on a batch day (5+ CVEs first tagged that day)")
print(q("""
    WITH f AS (SELECT cve, min(first_ts)::DATE d FROM circl
               WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot' GROUP BY cve),
         big AS (SELECT d FROM f GROUP BY d HAVING count(*) >= 5)
    SELECT count(*), avg((a.ad IN (SELECT d FROM big))::INT) FROM att a""")[0], "(n, share on batch day)")

print("\n== 6. KEV-listed study CVEs: CISA confirmed exploitation vs first sighting")
print(q("""SELECT count(*), avg((k.date_added < a.ad)::INT), median(a.ad - k.date_added) FILTER (k.date_added < a.ad),
                  quantile_cont(a.ad - k.date_added, 0.25) FILTER (k.date_added < a.ad),
                  quantile_cont(a.ad - k.date_added, 0.75) FILTER (k.date_added < a.ad)
           FROM att a JOIN kev k USING (cve)"""), "(n, share KEV first, median gap, p25, p75)")
