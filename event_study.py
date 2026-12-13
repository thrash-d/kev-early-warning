"""Event study: EPSS around the KEV listing day, by CVE age at listing and by model era."""
from pathlib import Path

import duckdb
import matplotlib.pyplot as plt

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
WINDOW = 60
COHORTS = [("published <=90d before listing", "#2a78d6"),
           ("published 90d-2y before", "#eb6834"),
           ("published >2y before", "#1baf7a")]
TEXT, MUTED, SURFACE, GRID = "#0b0b0b", "#52514e", "#fcfcfb", "#e4e3df"

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
con.execute(f"""
    CREATE TEMP VIEW aligned AS
    SELECT e.cve, (e.day - k.date_added) AS t, e.day, e.epss,
           CASE WHEN k.date_added - n.published <= 90 THEN '{COHORTS[0][0]}'
                WHEN k.date_added - n.published <= 730 THEN '{COHORTS[1][0]}'
                ELSE '{COHORTS[2][0]}' END AS cohort,
           f.model AS era
    FROM kev_epss e
    JOIN kev k USING (cve)
    JOIN nvd n USING (cve)
    JOIN epss_files f ON f.day = k.date_added
    WHERE k.date_added NOT IN ({backfill})
      AND e.day - k.date_added BETWEEN -{WINDOW} AND {WINDOW}
""")

series = con.execute("""
    SELECT cohort, t, median(epss), avg((epss >= 0.10)::INT), count(*)
    FROM aligned GROUP BY ALL ORDER BY cohort, t
""").fetchall()

plt.rcParams.update({"font.family": "Segoe UI", "font.size": 10, "text.color": TEXT,
                     "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED})
fig, (ax_med, ax_share) = plt.subplots(1, 2, figsize=(12, 4.6), facecolor=SURFACE)
for ax in (ax_med, ax_share):
    ax.set_facecolor(SURFACE)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.axvline(0, color=MUTED, linewidth=1, linestyle=(0, (3, 3)))
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.set_xlabel("days relative to KEV listing")
    ax.set_xlim(-WINDOW, WINDOW)

for name, color in COHORTS:
    rows = [r for r in series if r[0] == name]
    t = [r[1] for r in rows]
    n = max(r[4] for r in rows)
    ax_med.plot(t, [r[2] for r in rows], color=color, linewidth=2, label=f"{name} (max n={n})")
    ax_share.plot(t, [r[3] * 100 for r in rows], color=color, linewidth=2, label=name)

ax_med.set_yscale("log")
ax_med.set_title("Median EPSS score", loc="left", fontsize=11, color=TEXT)
ax_share.set_title("Share of CVEs with EPSS >= 0.10 (%)", loc="left", fontsize=11, color=TEXT)
ax_share.set_ylim(0, 100)
ax_med.text(1.5, ax_med.get_ylim()[0] * 1.15, "KEV listing", color=MUTED, fontsize=9)
fig.suptitle("EPSS around KEV listing, all KEV additions excluding backfill batches",
             x=0.01, ha="left", fontsize=12, color=TEXT)
fig.tight_layout(rect=(0, 0.08, 1, 1))
fig.legend(*ax_med.get_legend_handles_labels(), loc="lower center", ncol=3, frameon=False, fontsize=9)
Path("figures").mkdir(exist_ok=True)
fig.savefig("figures/event_study.png", dpi=160, facecolor=SURFACE)

print("cohort | n CVEs | median EPSS t=-30 / t=-1 / t=+7 / t=+30 | share>=0.10 t=-1 / t=+7")
for name, _ in COHORTS:
    pick = {r[1]: r for r in series if r[0] == name}
    n = con.execute("SELECT count(DISTINCT cve) FROM aligned WHERE cohort = ?", [name]).fetchone()[0]
    print(f"{name} | {n} | " + " / ".join(f"{pick[t][2]:.4f}" for t in (-30, -1, 7, 30))
          + f" | {pick[-1][3]:.1%} / {pick[7][3]:.1%}")

print("\nera at listing | n CVEs | median EPSS t=-1 | t=+7 | echo ratio | share>=0.10 t=-1 -> t=+7")
for era, n, pre, post, s_pre, s_post in con.execute("""
    SELECT era, count(DISTINCT cve),
           median(epss) FILTER (t = -1), median(epss) FILTER (t = 7),
           avg((epss >= 0.10)::INT) FILTER (t = -1), avg((epss >= 0.10)::INT) FILTER (t = 7)
    FROM aligned GROUP BY era ORDER BY era
""").fetchall():
    print(f"{era} | {n} | {pre:.4f} | {post:.4f} | {post / pre:.1f}x | {s_pre:.1%} -> {s_post:.1%}")
