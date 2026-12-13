"""Who warns before real attacks? Shadowserver honeypot "exploited" sightings via CIRCL as ground truth.

Honeypot coverage starts 2024-10-24. Only CVEs published from 2024-11-01 are used, so the first
honeypot sighting is the first observed exploitation, not a continuation from before coverage.
Honeypots see only network-reachable, mass-exploited bugs.
"""
import duckdb

PUB_START = "2024-11-01"
SOCIAL_START = "2024-12-19"  # Bluesky coverage start; later than Mastodon and Telegram post-2024 data

con = duckdb.connect("data/kev.duckdb", config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
con.execute("CREATE OR REPLACE TABLE circl AS SELECT * FROM read_csv('data/sources/circl_sightings.csv', header=true)")
con.execute("CREATE OR REPLACE TABLE ssvc AS SELECT * FROM read_csv('data/sources/ssvc_history.csv', header=true)")

con.execute(f"""
    CREATE OR REPLACE TEMP TABLE attacked AS
    SELECT c.cve, min(c.first_ts)::DATE AS attack_day, n.published
    FROM circl c JOIN nvd n USING (cve)
    WHERE c.type = 'exploited' AND c.source_family = 'shadowserver_honeypot' AND n.published >= DATE '{PUB_START}'
    GROUP BY c.cve, n.published
""")
o2 = """(WITH c AS (SELECT p.cve, p.owner, min(p.created) cr FROM poc_repos_seen p JOIN nvd n USING (cve)
                    WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2),
              r AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY cr) rn FROM c)
         SELECT cve, cr AS fs FROM r WHERE rn = 2)"""
first_of = lambda where: f"(SELECT cve, min(first_ts)::DATE AS fs FROM circl WHERE {where} GROUP BY cve)"
signals = {
    "KEV listing": "(SELECT cve, date_added AS fs FROM kev)",
    "EPSS >= 0.10": "(SELECT cve, c010 AS fs FROM cve_cross WHERE c010 > first_seen)",
    "PoC any repo": "(SELECT cve, min(created) AS fs FROM poc_repos_seen GROUP BY cve)",
    "PoC 2nd owner": o2,
    "nuclei template": "(SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source = 'nuclei' GROUP BY cve)",
    "Hacker News": "(SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source = 'hn' GROUP BY cve)",
    "Bluesky seen": first_of("source_family = 'bluesky'"),
    "Mastodon seen": first_of("source_family = 'mastodon'"),
    "Telegram seen": first_of("source_family = 'telegram'"),
    "SSVC poc": "(SELECT cve, first_poc_ts::DATE AS fs FROM ssvc)",
}
# Live-watch arms added on 2026-10-16: the post's headline rule, and EPSS without model-switch days as early_watch.py does.
signals["2nd owner or HN"] = f"""(SELECT cve, min(fs) AS fs FROM (SELECT * FROM {o2} UNION ALL
                                 SELECT * FROM {signals['Hacker News']}) GROUP BY cve)"""
signals["EPSS 0.10 no switch"] = """(SELECT cve, c010 AS fs FROM cve_cross WHERE c010 > first_seen
                                    AND c010 NOT IN (DATE '2025-03-17', DATE '2026-06-15'))"""
signals["nuclei or any PoC"] = f"""(SELECT cve, min(fs) AS fs FROM (SELECT * FROM {signals['nuclei template']} UNION ALL
                                   SELECT * FROM {signals['PoC any repo']}) GROUP BY cve)"""

n_att = q("SELECT count(*), median(attack_day - published) FROM attacked")[0]
print(f"CVEs published since {PUB_START} with honeypot exploitation: {n_att[0]} | median days publication -> first attack: {n_att[1]}")
print(f"   in KEV: {q('SELECT count(*) FROM attacked WHERE cve IN (SELECT cve FROM kev)')[0][0]}")

print("\n== Which signal came before the first observed attack?")
print("   signal          | before attack | same day | after | never | median lead (days, when before)")
for name, src in signals.items():
    r = q(f"""SELECT avg(coalesce(s.fs < a.attack_day, false)::INT), avg(coalesce(s.fs = a.attack_day, false)::INT),
                     avg(coalesce(s.fs > a.attack_day, false)::INT), avg((s.fs IS NULL)::INT),
                     median(a.attack_day - s.fs) FILTER (s.fs < a.attack_day)
              FROM attacked a LEFT JOIN {src} s USING (cve)""")[0]
    print(f"   {name:15} | {r[0]:13.1%} | {r[1]:8.1%} | {r[2]:5.1%} | {r[3]:5.1%} | {r[4]}")
any_sig = " UNION ALL ".join(f"SELECT * FROM {src}" for src in signals.values())
r = q(f"""SELECT avg((NOT EXISTS (SELECT 1 FROM ({any_sig}) s WHERE s.cve = a.cve AND s.fs < a.attack_day))::INT)
          FROM attacked a""")[0][0]
print(f"   no listed signal before the first sighting: {r:.1%}")

print("\n== Precision when the outcome is 'KEV or honeypot-exploited within 180 days'")
print(f"   signals from {PUB_START} to 2026-04-14, CVE at most 90 days old at signal time, not yet KEV-listed or attacked")
months = q(f"SELECT (DATE '2026-04-14' - DATE '{PUB_START}') / 30.44")[0][0]
for name in ("nuclei template", "PoC any repo", "PoC 2nd owner", "EPSS >= 0.10", "Hacker News", "Bluesky seen", "SSVC poc",
             "2nd owner or HN", "EPSS 0.10 no switch", "nuclei or any PoC"):
    n, kev_hit, any_hit = q(f"""
        WITH s AS (SELECT * FROM {signals[name]}),
             outcome AS (SELECT cve, min(d) AS d FROM (SELECT cve, date_added AS d FROM kev UNION ALL
                                                       SELECT cve, attack_day FROM attacked) GROUP BY cve)
        SELECT count(*),
               count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + 180),
               count(*) FILTER (o.d > s.fs AND o.d <= s.fs + 180)
        FROM s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve) LEFT JOIN outcome o USING (cve)
        WHERE s.fs BETWEEN DATE '{PUB_START}' AND DATE '2026-04-14' AND s.fs - n.published <= 90
          AND (o.d IS NULL OR o.d > s.fs)""")[0]
    print(f"   {name:15} | {n / months:6.1f}/mo | precision KEV only {kev_hit / n:6.2%} | KEV or honeypot {any_hit / n:6.2%}")

tot, notkev = q("""WITH h AS (SELECT DISTINCT upper(trim(cve)) AS cve FROM circl
                                 WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot')
                   SELECT count(*), count(*) FILTER (cve NOT IN (SELECT cve FROM kev)) FROM h""")[0]
print(f"\n== Honeypot-exploited CVEs (any publication date): {tot}, not in KEV: {notkev}")
print("\n== Honeypot-exploited CVEs (any publication date) not in KEV, by vendor of first CPE")
for r in q("""WITH h AS (SELECT DISTINCT cve FROM circl WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot')
              SELECT coalesce(n.cpe_vendor, '(no CPE)'), count(*) FILTER (h.cve NOT IN (SELECT cve FROM kev)), count(*)
              FROM h JOIN nvd n USING (cve) GROUP BY 1 ORDER BY 2 DESC, 3 DESC, 1 LIMIT 10"""):
    print(f"   {r[0]:24} not in KEV {r[1]:4} of {r[2]}")
