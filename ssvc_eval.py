"""CISA vulnrichment SSVC exploitation labels against KEV listing.

Uses the ssvc table from honeypot.py and poc_repos_seen from robustness.py.
"""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
KEV_START, KEV_END = "2024-06-01", "2026-10-14"
SIGNAL_END, FOLLOW_UP = "2025-10-14", 365

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
fresh = f"""(SELECT k.cve, k.date_added FROM kev k JOIN nvd n USING (cve)
            WHERE k.date_added BETWEEN DATE '{KEV_START}' AND DATE '{KEV_END}' AND k.date_added NOT IN ({backfill})
              AND k.date_added - n.published <= 90)"""

print(f"== Fresh KEV listings {KEV_START} to {KEV_END}: n, label before listing, same day, median lead when before")
for col in ("first_active_ts", "first_poc_ts"):
    print(f"   {col:16}", q(f"""
        SELECT count(*), avg(coalesce(s.{col}::DATE < f.date_added, false)::INT),
               avg(coalesce(s.{col}::DATE = f.date_added, false)::INT),
               median(f.date_added - s.{col}::DATE) FILTER (s.{col}::DATE < f.date_added)
        FROM {fresh} f LEFT JOIN ssvc s USING (cve)""")[0])
print("   CVEs labeled active today without a KEV entry:",
      q("SELECT count(*) FROM ssvc WHERE current_exploitation = 'active' AND cve NOT IN (SELECT cve FROM kev)")[0][0])

poc = "(SELECT cve, first_poc_ts::DATE AS fs FROM ssvc WHERE first_poc_ts IS NOT NULL)"
months = q(f"SELECT (DATE '{SIGNAL_END}' - DATE '{KEV_START}') / 30.44")[0][0]
n, hits = q(f"""
    SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + {FOLLOW_UP})
    FROM {poc} s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
    WHERE s.fs BETWEEN DATE '{KEV_START}' AND DATE '{SIGNAL_END}' AND s.fs - n.published <= 90
      AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
print(f"\n== Deployable 'poc' label, CVE <= 90 days old: {n / months:.0f}/mo, precision {hits / n:.2%} ({FOLLOW_UP}d)")

# owner2 duplicated in rigor.py and hn_eval.py; change all together.
owner2 = """(WITH c AS (SELECT p.cve, p.owner, min(p.created) AS created FROM poc_repos_seen p JOIN nvd n USING (cve)
                       WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2),
                  r AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY created) AS rn FROM c)
             SELECT cve, created AS fs FROM r WHERE rn = 2)"""
print("\n== Same fresh listings, warned before listing: 2nd-owner PoC, SSVC poc, either")
print("  ", q(f"""
    SELECT avg(coalesce(o.fs < f.date_added, false)::INT), avg(coalesce(s.fs < f.date_added, false)::INT),
           avg(coalesce(o.fs < f.date_added OR s.fs < f.date_added, false)::INT)
    FROM {fresh} f LEFT JOIN {owner2} o USING (cve) LEFT JOIN {poc} s USING (cve)""")[0])
