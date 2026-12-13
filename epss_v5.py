"""How the v2026.06.15 model (probably EPSS v5) scores fresh CVEs, and whether it still reacts to exploit code.

Prompted by the live watch's EPSS arm, which fired far below its study baseline.
"""
import os

import duckdb

SWITCH = "2026-06-15"
DAYS = ["2026-05-01", "2026-06-14", "2026-06-15", "2026-07-15", "2026-08-15", "2026-09-15", "2026-10-14"]

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()

print("== Daily snapshot: model, CVEs scored, >= 0.10, >= 0.50, fresh (<= 90 days) CVEs >= 0.10, fresh CVEs scored")
for d in DAYS:
    print(f"   {d}", q(f"""
        SELECT f.model, count(*), count(*) FILTER (epss >= 0.10), count(*) FILTER (epss >= 0.50),
               count(*) FILTER (epss >= 0.10 AND e.day - n.published <= 90), count(*) FILTER (e.day - n.published <= 90)
        FROM epss e JOIN epss_files f USING (day) LEFT JOIN nvd n USING (cve)
        WHERE e.day = DATE '{d}' GROUP BY 1""")[0])

print("\n== By publication month: CVEs, reaching >= 0.10 within 30 days, median score at age 14 days")
for row in q("""
    WITH n AS (SELECT cve, published FROM nvd WHERE published BETWEEN DATE '2025-06-01' AND DATE '2026-08-31')
    SELECT strftime(n.published, '%Y-%m'), count(DISTINCT n.cve),
           count(DISTINCT e.cve) FILTER (e.epss >= 0.10 AND e.day <= n.published + 30),
           median(e.epss) FILTER (e.day = n.published + 14)
    FROM n LEFT JOIN epss e ON e.cve = n.cve AND e.day BETWEEN n.published AND n.published + 30
    GROUP BY 1 ORDER BY 1"""):
    print("  ", row)

print("\n== Fresh CVEs with a first nuclei template, by template month:"
      " n, median EPSS day -1, median day +14, share >= 0.10 on day +14")
con.execute("""
    CREATE TEMP TABLE tmpl AS
    SELECT cve, min(timezone('UTC', first_seen))::DATE AS fs FROM signals WHERE source = 'nuclei' GROUP BY cve
""")
monthly = q(f"""
    SELECT strftime(s.fs, '%Y-%m'), count(*), median(b.epss), median(a.epss), avg((a.epss >= 0.10)::INT)
    FROM tmpl s JOIN nvd n USING (cve)
    JOIN epss b ON b.cve = s.cve AND b.day = s.fs - 1
    JOIN epss a ON a.cve = s.cve AND a.day = s.fs + 14
    WHERE s.fs BETWEEN DATE '2025-06-01' AND DATE '2026-09-30' AND s.fs - n.published BETWEEN 0 AND 90
      AND NOT (DATE '{SWITCH}' BETWEEN s.fs - 1 AND s.fs + 14)
    GROUP BY 1 ORDER BY 1""")
for row in monthly:
    print("  ", row)

# A stalled input feed would freeze scores, and CVEs with a new template would stop moving.
print("\n== Day-over-day movement, Wednesdays: fresh CVEs scored, share changed, older CVEs changed,"
      " fresh share up, median score at age 7-30 days")
for row in q(f"""
    SELECT t.day, count(*) FILTER (age <= 90),
           round(avg((t.epss <> y.epss)::INT) FILTER (age <= 90), 4),
           round(avg((t.epss <> y.epss)::INT) FILTER (age > 90), 4),
           round(avg((t.epss > y.epss)::INT) FILTER (age <= 90), 4),
           median(t.epss) FILTER (age BETWEEN 7 AND 30)
    FROM (SELECT e.*, e.day - n.published AS age FROM epss e JOIN nvd n USING (cve)
          WHERE e.day BETWEEN DATE '2026-03-01' AND DATE '2026-10-14' AND dayofweek(e.day) = 3
            AND e.day <> DATE '{SWITCH}') t
    JOIN epss y ON y.cve = t.cve AND y.day = t.day - 1
    GROUP BY 1 ORDER BY 1"""):
    print("  ", row)

print("\n== Fresh CVEs with a first nuclei template, by template month:"
      " n, share whose score changed, share up 50%+, by day +14")
for row in q(f"""
    SELECT strftime(s.fs, '%Y-%m'), count(*), round(avg((a.epss <> b.epss)::INT), 3),
           round(avg((a.epss > b.epss * 1.5)::INT), 3)
    FROM tmpl s JOIN nvd n USING (cve)
    JOIN epss b ON b.cve = s.cve AND b.day = s.fs - 1
    JOIN epss a ON a.cve = s.cve AND a.day = s.fs + 14
    WHERE s.fs BETWEEN DATE '2026-01-01' AND DATE '2026-09-30' AND s.fs - n.published BETWEEN 0 AND 90
      AND NOT (DATE '{SWITCH}' BETWEEN s.fs - 1 AND s.fs + 14)
    GROUP BY 1 ORDER BY 1"""):
    print("  ", row)

print("\n== CVEs published after the switch: first crossing within 90 days, by crossing month")
for t in (0.10, 0.05, 0.03, 0.02):
    print(f"   {t}", q(f"""
        SELECT strftime(d, '%Y-%m'), count(*) FROM (
            SELECT e.cve, min(e.day) AS d FROM epss e JOIN nvd n USING (cve)
            WHERE n.published > DATE '{SWITCH}' AND e.day - n.published BETWEEN 0 AND 90 AND e.epss >= {t}
            GROUP BY 1)
        GROUP BY 1 ORDER BY 1"""))

# Chart for archive/drafts/epss-v5-post.md, in the Thrash'd palette.
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

fig, ax = plt.subplots(figsize=(9, 4.5), facecolor="#141414")
ax.set_facecolor("#141414")
ax.bar([m for m, *_ in monthly], [r[4] * 100 for r in monthly],
       color=["#E84430" if m >= SWITCH[:7] else "#8a8a8a" for m, *_ in monthly])
ax.set_ylabel("% at or above 0.10, 14 days after", color="white")
ax.set_title("New CVEs that got a nuclei template: EPSS 14 days later\n(grey: old model, red: v5)",
             color="white", loc="left")
ax.tick_params(colors="white", labelsize=8)
plt.setp(ax.get_xticklabels(), rotation=45, ha="right")
for side in ax.spines.values():
    side.set_color("#444444")
fig.tight_layout()
os.makedirs("archive/drafts/img", exist_ok=True)
fig.savefig("archive/drafts/img/epss-v5.png", dpi=150)
