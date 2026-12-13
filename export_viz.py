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

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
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

# Not on the dashboard; HANDOFF.md cites it.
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

# Equal-budget comparison: same rules and windows as hn_eval.py and rigor.py (365-day follow-up).
SIGNAL_START, SIGNAL_END = "2022-01-01", "2025-10-14"
SWITCHES = "DATE '2022-02-04', DATE '2023-03-07', DATE '2025-03-17', DATE '2026-06-15'"
budget_rules = {
    "2nd-author PoC or Hacker News": f"""(SELECT cve, min(fs) AS fs FROM (SELECT * FROM {O2} UNION ALL
                                        SELECT * FROM {SIGNALS['Hacker News']}) GROUP BY cve)""",
    "EPSS reaches 0.10": f"(SELECT * FROM {SIGNALS['EPSS ≥ 0.10']} WHERE fs NOT IN ({SWITCHES}))",
}
budget_months = q(f"SELECT DATE '{SIGNAL_END}' - DATE '{SIGNAL_START}'")[0][0] / 30.44
budget = []
for name, src in budget_rules.items():
    n, hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + 365)
        FROM {src} s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{SIGNAL_START}' AND DATE '{SIGNAL_END}' AND s.fs - n.published <= 90
          AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    pod = q(f"""
        SELECT avg(coalesce(s.fs < k.date_added, false)::INT) FROM kev k JOIN nvd n USING (cve) LEFT JOIN {src} s USING (cve)
        WHERE k.date_added BETWEEN DATE '2022-01-01' AND DATE '2026-10-14' AND k.date_added NOT IN ({BACKFILL})
          AND k.date_added - n.published <= 90""")[0][0]
    budget.append((name, round(n / budget_months, 1), round(hits / n, 4), round(pod, 4)))
write("budget.csv", ["rule", "alerts_per_month", "precision", "caught_before_kev"], budget)

# Yes/no outcome against honeypots, as in honeypot.py: KEV or a honeypot sighting within 180 days.
hp_rules = {
    "nuclei template": SIGNALS["nuclei template"],
    "PoC from 2nd author": O2,
    "2nd-author PoC or nuclei": f"""(SELECT cve, min(fs) AS fs FROM (SELECT * FROM {O2} UNION ALL
                                    SELECT * FROM {SIGNALS['nuclei template']}) GROUP BY cve)""",
    "EPSS reaches 0.10": SIGNALS["EPSS ≥ 0.10"],
    "Hacker News": SIGNALS["Hacker News"],
    "Any GitHub PoC": SIGNALS["Any GitHub PoC"],
    "CISA SSVC poc label": SIGNALS["CISA SSVC “poc”"],
}
hp_months = q("SELECT (DATE '2026-04-14' - DATE '2024-11-01') / 30.44")[0][0]
hp = []
for name, src in hp_rules.items():
    n, kev_hit, any_hit = q(f"""
        WITH s AS (SELECT * FROM {src}),
             outcome AS (SELECT cve, min(d) AS d FROM (SELECT cve, date_added AS d FROM kev UNION ALL
                                                       SELECT cve, ad FROM att) GROUP BY cve)
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + 180),
               count(*) FILTER (o.d > s.fs AND o.d <= s.fs + 180)
        FROM s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve) LEFT JOIN outcome o USING (cve)
        WHERE s.fs BETWEEN DATE '2024-11-01' AND DATE '2026-04-14' AND s.fs - n.published <= 90
          AND (o.d IS NULL OR o.d > s.fs)""")[0]
    hp.append((name, round(n / hp_months, 1), round(kev_hit / n, 4), round(any_hit / n, 4)))
write("honeypot_precision.csv", ["rule", "alerts_per_month", "precision_kev", "precision_kev_or_honeypot"], hp)

# EPSS reaction to a new nuclei template, as in epss_v5.py.
write("v5_templates.csv", ["month", "model", "templates", "share_ge_010_day14"], q("""
    WITH t AS (SELECT cve, min(timezone('UTC', first_seen))::DATE AS fs FROM signals WHERE source = 'nuclei' GROUP BY cve)
    SELECT strftime(t.fs, '%Y-%m'), any_value(f.model), count(*), round(avg((a.epss >= 0.10)::INT), 4)
    FROM t JOIN nvd n USING (cve) JOIN epss_files f ON f.day = t.fs + 14
    JOIN epss b ON b.cve = t.cve AND b.day = t.fs - 1 JOIN epss a ON a.cve = t.cve AND a.day = t.fs + 14
    WHERE t.fs BETWEEN DATE '2025-06-01' AND DATE '2026-09-30' AND t.fs - n.published BETWEEN 0 AND 90
      AND NOT (DATE '2026-06-15' BETWEEN t.fs - 1 AND t.fs + 14)
    GROUP BY 1 ORDER BY 1"""))

h = q("""SELECT count(DISTINCT cve), count(DISTINCT cve) FILTER (cve NOT IN (SELECT cve FROM kev))
         FROM circl WHERE type = 'exploited' AND source_family = 'shadowserver_honeypot'""")[0]
write("headline.csv", ["metric", "value"], [
    ("honeypot_exploited_cves", h[0]),
    ("honeypot_exploited_not_in_kev", h[1]),
    ("share_not_in_kev", round(h[1] / h[0], 4)),
])
