"""PLAN question 7: does a fast EPSS rise warn earlier than a fixed level?

Velocity rule: the score is at least RATIO times its value 7 days earlier and at least FLOOR. The CVE is at
most 90 days old, and no model switch falls inside the 7 days. Parameters are tuned on 2022 to 2024 signals.
The test window, 2025-01-01 to 2025-10-14, runs once; its end leaves a full 365-day follow-up.
"""
import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
MODEL_SWITCH_DAYS = ["2022-02-04", "2023-03-07", "2025-03-17", "2026-06-15"]
TRAIN = ("2022-01-01", "2024-12-31")
TEST = ("2025-01-01", "2025-10-14")
RATIOS = [2, 3, 5, 10]
FLOORS = [0.005, 0.01, 0.02, 0.05, 0.10]
FOLLOW_UP, MAX_AGE, STEP = 365, 90, 7

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
switches = ", ".join(f"DATE '{d}'" for d in MODEL_SWITCH_DAYS)

con.execute(f"""
    CREATE TEMP TABLE young AS
    SELECT e.cve, e.day, e.epss FROM epss e JOIN nvd n USING (cve)
    WHERE n.published >= DATE '2021-10-01' AND e.day BETWEEN n.published AND n.published + {MAX_AGE}""")
con.execute(f"""
    CREATE TEMP TABLE pairs AS
    SELECT a.cve, a.day, a.epss, b.epss AS before FROM young a JOIN young b ON b.cve = a.cve AND b.day = a.day - {STEP}
    WHERE NOT EXISTS (SELECT 1 FROM (SELECT unnest([{switches}]) AS s) WHERE s > b.day AND s <= a.day)""")
print(f"CVE-day pairs, CVE <= {MAX_AGE} days old, no model switch inside the {STEP}-day step: {q('SELECT count(*) FROM pairs')[0][0]:,}")


def velocity(ratio, floor):
    return f"(SELECT cve, min(day) AS fs FROM pairs WHERE epss >= {floor} AND epss >= {ratio} * before GROUP BY cve)"


# Same age and switch-day limits as the velocity rule, so the comparison is like for like.
level = f"""(SELECT cve, min(day) AS fs FROM young WHERE epss >= 0.10 AND day NOT IN ({switches})
             AND cve NOT IN (SELECT cve FROM young WHERE epss >= 0.10 AND day < DATE '2022-01-01') GROUP BY cve)"""


def score(src, start, end):
    """Alerts per month, precision at 365 days, and POD on fresh KEV listings in the same window plus follow-up."""
    months = q(f"SELECT (DATE '{end}' - DATE '{start}') / 30.44")[0][0]
    n, hits = q(f"""
        SELECT count(*), count(*) FILTER (k.date_added > s.fs AND k.date_added <= s.fs + {FOLLOW_UP})
        FROM {src} s LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{start}' AND DATE '{end}' AND (k.date_added IS NULL OR k.date_added > s.fs)""")[0]
    kev_n, pod, lead = q(f"""
        SELECT count(*), avg(coalesce(s.fs < k.date_added, false)::INT), median(k.date_added - s.fs) FILTER (s.fs < k.date_added)
        FROM kev k JOIN nvd n USING (cve) LEFT JOIN {src} s USING (cve)
        WHERE k.date_added BETWEEN DATE '{start}' AND DATE '{end}' + {MAX_AGE} AND k.date_added NOT IN ({backfill})
          AND n.published >= DATE '{start}' AND k.date_added - n.published <= {MAX_AGE}""")[0]
    return n / months, hits / n if n else 0.0, pod, lead, kev_n


fmt = lambda r: f"{r[0]:7.1f}/mo | precision {r[1]:6.2%} | fresh POD {r[2]:5.1%} of {r[4]} | median lead {r[3]}"
base_train = score(level, *TRAIN)
print(f"\n== Train {TRAIN[0]} to {TRAIN[1]}")
print(f"   level EPSS >= 0.10       {fmt(base_train)}")
grid = []
for ratio in RATIOS:
    for floor in FLOORS:
        r = score(velocity(ratio, floor), *TRAIN)
        grid.append((r, ratio, floor))
        print(f"   ratio {ratio:2}x floor {floor:5.3f}   {fmt(r)}")

# Pick the highest-POD setting that alerts no more often than the level rule.
best = max((g for g in grid if g[0][0] <= base_train[0]), key=lambda g: (g[0][2], g[0][1]))
ratio, floor = best[1], best[2]
print(f"\n   chosen: ratio {ratio}x floor {floor} (highest train POD at or below the level rule's volume)")

print(f"\n== Test {TEST[0]} to {TEST[1]}, run once")
print(f"   level EPSS >= 0.10       {fmt(score(level, *TEST))}")
print(f"   velocity {ratio}x / {floor:<5}     {fmt(score(velocity(ratio, floor), *TEST))}")
either = f"(SELECT cve, min(fs) AS fs FROM (SELECT * FROM {level} UNION ALL SELECT * FROM {velocity(ratio, floor)}) GROUP BY cve)"
print(f"   either                   {fmt(score(either, *TEST))}")

print("\n== Test-window fresh KEV CVEs warned by both: which fired first (velocity earlier, same day, level earlier)")
print("  ", q(f"""
    SELECT count(*), count(*) FILTER (v.fs < l.fs), count(*) FILTER (v.fs = l.fs), count(*) FILTER (v.fs > l.fs),
           median(l.fs - v.fs)
    FROM kev k JOIN nvd n USING (cve) JOIN {velocity(ratio, floor)} v USING (cve) JOIN {level} l USING (cve)
    WHERE k.date_added BETWEEN DATE '{TEST[0]}' AND DATE '{TEST[1]}' + {MAX_AGE} AND k.date_added NOT IN ({backfill})
      AND n.published >= DATE '{TEST[0]}' AND k.date_added - n.published <= {MAX_AGE}
      AND v.fs < k.date_added AND l.fs < k.date_added""")[0], "(n, velocity first, same day, level first, median days velocity ahead)")
