"""Export the aggregated tables behind the dashboard to viz/*.csv."""
import csv
from pathlib import Path

import duckdb

OUT = Path("viz")
BACKFILL = "DATE '2021-11-03', DATE '2022-03-03', DATE '2022-03-25', DATE '2022-06-08'"
O2 = """(WITH c AS (SELECT p.cve, p.owner, min(p.created) cr FROM poc_repos_seen p JOIN nvd n USING (cve)
                    WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2),
              r AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY cr) rn FROM c)
         SELECT cve, cr AS fs FROM r WHERE rn = 2)"""
SIGNALS = {
    "nuclei template": "(SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source = 'nuclei' GROUP BY cve)",
    "EPSS ≥ 0.10": "(SELECT cve, c010 AS fs FROM cve_cross WHERE c010 > first_seen)",
    "Any GitHub PoC": "(SELECT cve, min(created) AS fs FROM poc_repos_seen GROUP BY cve)",
    "CISA SSVC “poc”": "(SELECT cve, first_poc_ts::DATE AS fs FROM ssvc)",
    "PoC from 2nd author": O2,
    "CISA KEV listing": "(SELECT cve, date_added AS fs FROM kev)",
    "Hacker News": "(SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source = 'hn' GROUP BY cve)",
}

con = duckdb.connect("data/kev.duckdb", read_only=True)
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
con.execute("""CREATE TEMP TABLE att AS SELECT c.cve, min(c.first_ts)::DATE ad FROM circl c JOIN nvd n USING (cve)
               WHERE c.type = 'exploited' AND c.source_family = 'shadowserver_honeypot' AND n.published >= DATE '2024-11-01'
               GROUP BY 1""")


def write(name, header, rows):
    OUT.mkdir(exist_ok=True)
    with open(OUT / name, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    print(name, len(rows))


race = []
for name, src in SIGNALS.items():
    r = q(f"""SELECT avg(coalesce(s.fs < a.ad, false)::INT), avg(coalesce(s.fs = a.ad, false)::INT),
                     avg(coalesce(s.fs > a.ad, false)::INT), avg((s.fs IS NULL)::INT), median(a.ad - s.fs) FILTER (s.fs < a.ad)
              FROM att a LEFT JOIN {src} s USING (cve)""")[0]
    race.append((name, *(round(x, 4) for x in r[:4]), r[4]))
write("race.csv", ["signal", "before", "same_day", "after", "never", "median_lead_days"], race)

months = 529 / 30.44
knee = []
for combo in (["nuclei template"], ["nuclei template", "EPSS ≥ 0.10"], ["nuclei template", "Any GitHub PoC"],
              ["nuclei template", "CISA SSVC “poc”"], ["nuclei template", "Any GitHub PoC", "CISA SSVC “poc”"],
              ["EPSS ≥ 0.10"], ["Any GitHub PoC"], ["CISA SSVC “poc”"]):
    u = " UNION ALL ".join(f"SELECT * FROM {SIGNALS[k]}" for k in combo)
    pod = q(f"SELECT avg(coalesce(s.fs < a.ad, false)::INT) FROM att a LEFT JOIN (SELECT cve, min(fs) fs FROM ({u}) GROUP BY cve) s USING (cve)")[0][0]
    vol = q(f"""SELECT count(*) FROM (SELECT cve, min(fs) fs FROM ({u}) GROUP BY cve) s JOIN nvd n USING (cve)
                WHERE s.fs BETWEEN DATE '2024-11-01' AND DATE '2026-04-14' AND s.fs - n.published <= 90""")[0][0]
    knee.append((" + ".join(combo), round(pod, 4), round(vol / months, 1)))
write("knee.csv", ["rule", "catches_before_attack", "alerts_per_month"], knee)

write("kev_gap.csv", ["vendor", "not_in_kev", "in_kev"], q("""
    WITH h AS (SELECT DISTINCT cve FROM circl WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot')
    SELECT coalesce(n.cpe_vendor, '(no CPE)') v, count(*) FILTER (h.cve NOT IN (SELECT cve FROM kev)) nk,
           count(*) FILTER (h.cve IN (SELECT cve FROM kev))
    FROM h JOIN nvd n USING (cve) GROUP BY 1 ORDER BY nk DESC, 1 LIMIT 12"""))

write("event.csv", ["cohort", "t", "median_epss", "share_ge_010"], q(f"""
    SELECT CASE WHEN k.date_added - n.published <= 90 THEN 'Published ≤90 days before'
                WHEN k.date_added - n.published <= 730 THEN '90 days – 2 years' ELSE 'Older than 2 years' END,
           e.day - k.date_added, round(median(e.epss), 5), round(avg((e.epss >= 0.10)::INT), 4)
    FROM kev_epss e JOIN kev k USING (cve) JOIN nvd n USING (cve)
    WHERE k.date_added NOT IN ({BACKFILL}) AND e.day - k.date_added BETWEEN -60 AND 60
    GROUP BY 1, 2 ORDER BY 1, 2"""))

write("poc_speed.csv", ["year", "cves_published", "median_days_to_first_poc", "share_poc_within_30d"], q("""
    WITH f AS (SELECT p.cve, p.created FROM poc_repos_seen p JOIN nvd n USING (cve) WHERE NOT p.fork AND p.created >= n.published),
    c AS (SELECT n.cve, year(n.published) y, n.published, min(f.created) fp FROM nvd n LEFT JOIN f USING (cve)
          WHERE n.published BETWEEN DATE '2021-01-01' AND DATE '2026-09-14' GROUP BY ALL)
    SELECT y, count(*), median(fp - published) FILTER (fp - published <= 365), round(avg(coalesce(fp - published <= 30, false)::INT), 4)
    FROM c GROUP BY y ORDER BY y"""))

write("flood.csv", ["month", "cves_published", "kev_added"], q(f"""
    WITH m AS (SELECT strftime(published, '%Y-%m') mo, count(*) n FROM nvd
               WHERE published BETWEEN DATE '2021-01-01' AND DATE '2026-09-30' AND status <> 'Rejected' GROUP BY 1),
         k AS (SELECT strftime(date_added, '%Y-%m') mo, count(*) n FROM kev WHERE date_added NOT IN ({BACKFILL}) GROUP BY 1)
    SELECT m.mo, m.n, coalesce(k.n, 0) FROM m LEFT JOIN k USING (mo) ORDER BY 1"""))

h = q("""SELECT count(DISTINCT cve), count(DISTINCT cve) FILTER (cve NOT IN (SELECT cve FROM kev))
         FROM circl WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot'""")[0]
nuc = next(r for r in race if r[0] == "nuclei template")
kev = next(r for r in race if r[0] == "CISA KEV listing")
write("headline.csv", ["metric", "value"], [
    ("honeypot_exploited_cves", h[0]),
    ("honeypot_exploited_not_in_kev", h[1]),
    ("share_not_in_kev", round(h[1] / h[0], 4)),
    ("attacked_cves_studied", q("SELECT count(*) FROM att")[0][0]),
    ("nuclei_before_attack", nuc[1]),
    ("nuclei_median_lead_days", nuc[5]),
    ("kev_before_attack", kev[1]),
])
