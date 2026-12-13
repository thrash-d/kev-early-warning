"""Who warns first: each public signal vs KEV listing, compared with point-in-time EPSS >= 0.10.

Day granularity: KEV dateAdded has no time of day, so "same day" is the finest bucket.
"""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
KEV_START, KEV_END = "2022-01-01", "2026-10-14"
EVENT_END = "2025-10-14"  # last signal day with a full follow-up year
FOLLOW_UP = 365
GROUPS = {
    "nuclei": ["nuclei"], "metasploit": ["metasploit"], "poc_github": ["poc_github"], "exploitdb": ["exploitdb"],
    "any_weaponization": ["nuclei", "metasploit", "poc_github", "exploitdb"],
    "msrc_itw": ["msrc_itw"], "p0_itw": ["p0_itw"],
}

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)

print("== Spot checks (known dates: Log4Shell disclosed 2021-12-09, KEV 2021-12-10; PAN-OS CVE-2024-3400 KEV 2024-04-12)")
for row in q("""SELECT cve, source, first_seen::DATE, detail FROM signals
                WHERE cve IN ('CVE-2021-44228', 'CVE-2024-3400') ORDER BY 1, 3"""):
    print("  ", row)

con.execute(f"""
    CREATE TEMP TABLE listed AS
    SELECT k.cve, k.date_added, k.vendor,
           CASE WHEN k.date_added - n.published <= 90 THEN 'fresh' ELSE 'older' END AS cohort,
           x.c010 AS epss_cross
    FROM kev k JOIN nvd n USING (cve) LEFT JOIN cve_cross x USING (cve)
    WHERE k.date_added BETWEEN DATE '{KEV_START}' AND DATE '{KEV_END}' AND k.date_added NOT IN ({backfill})
""")

BUCKETS = """
    CASE WHEN d IS NULL THEN 'never'
         WHEN d > 30 THEN 'a >30d before' WHEN d > 7 THEN 'b 8-30d before' WHEN d > 1 THEN 'c 2-7d before'
         WHEN d = 1 THEN 'd 1d before' WHEN d = 0 THEN 'e same day' ELSE 'f after' END"""


def first_seen(sources):
    names = ", ".join(f"'{s}'" for s in sources)
    return f"(SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source IN ({names}) GROUP BY cve)"


for cohort in ("fresh", "older"):
    print(f"\n== KEV listings {KEV_START}..{KEV_END}, cohort={cohort}: when did each signal first appear?")
    n = q(f"SELECT count(*) FROM listed WHERE cohort = '{cohort}'")[0][0]
    print(f"   n={n} | columns: >30d / 8-30d / 2-7d / 1d before / same day / after / never | median lead when before")
    sets = {**GROUPS, "EPSS>=0.10": None}
    for name, sources in sets.items():
        src = (f"(SELECT cve, epss_cross AS fs FROM listed)" if sources is None else first_seen(sources))
        rows = dict(q(f"""
            WITH j AS (SELECT l.cve, l.date_added - s.fs AS d FROM listed l LEFT JOIN {src} s USING (cve)
                       WHERE l.cohort = '{cohort}')
            SELECT {BUCKETS} AS b, count(*) FROM j GROUP BY 1"""))
        med = q(f"""SELECT median(l.date_added - s.fs) FROM listed l JOIN {src} s USING (cve)
                    WHERE l.cohort = '{cohort}' AND s.fs < l.date_added""")[0][0]
        keys = ["a >30d before", "b 8-30d before", "c 2-7d before", "d 1d before", "e same day", "f after", "never"]
        print(f"   {name:18} " + " ".join(f"{rows.get(k, 0) / n:6.1%}" for k in keys) + f" | {med or 0:.0f}d")

print(f"\n== Precision: signals first seen {KEV_START}..{EVENT_END}, CVE not yet in KEV; hit = KEV within {FOLLOW_UP}d")
months = q(f"SELECT DATE '{EVENT_END}' - DATE '{KEV_START}'")[0][0] / 30.44
for name, sources in GROUPS.items():
    n, hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + {FOLLOW_UP})
        FROM {first_seen(sources)} s LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{KEV_START}' AND DATE '{EVENT_END}'
          AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    print(f"   {name:18} signals/mo {n / months:7.1f} | precision {hits / n if n else 0:6.1%}")

print("\n== Vendor ITW flag -> KEV lag (days), all years, CVEs in both")
for src in ("msrc_itw", "p0_itw"):
    print(f"   {src}:", q(f"""
        SELECT count(*), median(k.date_added - s.first_seen::DATE),
               avg((k.date_added - s.first_seen::DATE <= 0)::INT), avg((k.date_added - s.first_seen::DATE <= 1)::INT),
               avg((k.date_added - s.first_seen::DATE <= 7)::INT), max(k.date_added - s.first_seen::DATE)
        FROM signals s JOIN kev k USING (cve)
        WHERE s.source = '{src}' AND k.date_added NOT IN ({backfill}) AND s.first_seen::DATE >= DATE '2021-11-03'""")[0],
          "(n, median lag, share KEV same day or earlier, <=1d, <=7d, max)")
