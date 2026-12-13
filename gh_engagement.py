"""GH Archive checks: PoC-in-GitHub dates against GitHub's own events, and engagement against authorship.

Loads data/sources/gharchive/ into tables gh_repos and gh_daily. Uses poc_repos_seen from robustness.py.
Only the clean window, 2023-01-13 to 2024-06-03, is used; see gharchive_build.py for the coverage gaps.
"""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
WINDOW_START, WINDOW_END = "2023-01-13", "2024-06-03"
KEV_START = "2023-02-01"
THRESHOLDS = [5, 20, 50, 100]

con = duckdb.connect("data/kev.duckdb", config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)

con.execute("""CREATE OR REPLACE TABLE gh_repos AS
               SELECT cve, repo_name, actor_login, created_at_utc::TIMESTAMP AS created_at
               FROM read_csv('data/sources/gharchive/repos.csv', all_varchar=true)""")
con.execute("CREATE OR REPLACE TABLE gh_daily AS SELECT * FROM read_csv('data/sources/gharchive/daily_activity.csv')")

print("== PoC-in-GitHub first repo against GH Archive first repo, CVEs whose first GitHub repo falls in the window")
# The window's first day is partial: the archive starts at 2023-01-13 21:00 UTC.
total, both, on_or_before, within_1d, missing = q(f"""
    WITH g AS (SELECT cve, min(created_at)::DATE AS d FROM gh_repos GROUP BY cve
               HAVING min(created_at) >= DATE '{WINDOW_START}' + 1 AND min(created_at) < DATE '{WINDOW_END}'),
         p AS (SELECT cve, min(created) AS d FROM poc_repos_seen GROUP BY cve)
    SELECT count(*), count(p.cve), avg((p.d <= g.d)::INT) FILTER (p.cve IS NOT NULL),
           avg((p.d <= g.d + 1)::INT) FILTER (p.cve IS NOT NULL), count(*) FILTER (p.cve IS NULL)
    FROM g LEFT JOIN p USING (cve)""")[0]
print(f"   CVEs with CVE-named repos: {total} | in both: {both} | PoC-in-GitHub on or before GitHub: {on_or_before:.1%}"
      f" | no more than 1 day later: {within_1d:.1%} | never in PoC-in-GitHub: {missing}")

print(f"\n== Engagement against authorship: fresh KEV listings {KEV_START} to {WINDOW_END}, CVE <= 90 days old at signal")
rules = {"PoC 2nd distinct owner": """(
    WITH c AS (SELECT p.cve, p.owner, min(p.created) AS created FROM poc_repos_seen p JOIN nvd n USING (cve)
               WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2),
         r AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY created) AS rn FROM c)
    SELECT cve, created AS fs FROM r WHERE rn = 2)"""}
for k in THRESHOLDS:
    # Running totals use only events up to each day, so the signal is known on its date.
    rules[f"Stars plus forks >= {k}"] = f"""(
        SELECT cve, min(day) AS fs FROM (
            SELECT cve, day, sum(stars + forks) OVER (PARTITION BY cve ORDER BY day) AS total FROM gh_daily)
        WHERE total >= {k} GROUP BY cve)"""
fresh = f"""(SELECT k.cve, k.date_added FROM kev k JOIN nvd n USING (cve)
            WHERE k.date_added BETWEEN DATE '{KEV_START}' AND DATE '{WINDOW_END}' AND k.date_added NOT IN ({backfill})
              AND k.date_added - n.published <= 90)"""
months = q(f"SELECT (DATE '{WINDOW_END}' - DATE '{WINDOW_START}') / 30.44")[0][0]
print(f"   fresh KEV CVEs: {q(f'SELECT count(*) FROM {fresh}')[0][0]}")
for name, src in rules.items():
    pod = q(f"SELECT avg(coalesce(s.fs < f.date_added, false)::INT) FROM {fresh} f LEFT JOIN {src} s USING (cve)")[0][0]
    n, hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + 365)
        FROM {src} s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{WINDOW_START}' AND DATE '{WINDOW_END}' AND s.fs - n.published <= 90
          AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    print(f"   {name:24} | fresh POD {pod:5.1%} | {n / months:5.1f}/mo | precision, KEV within 365d {hits / n:6.2%}")
