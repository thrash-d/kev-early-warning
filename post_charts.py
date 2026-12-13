"""Charts for archive/drafts/post.md, written to archive/drafts/img/. Reads viz/*.csv and, for the timelines, data/kev.duckdb.

Run after export_viz.py and vendor_rule.py.
"""
import csv
from pathlib import Path

import duckdb
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

BG, RED, GREY, FG, DIM = "#141414", "#E84430", "#8a8a8a", "#f2f2f2", "#444444"
OUT = Path("archive/drafts/img")
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.size": 11, "text.color": FG, "axes.labelcolor": FG, "xtick.color": FG,
                     "ytick.color": FG, "axes.edgecolor": DIM, "figure.facecolor": BG, "axes.facecolor": BG})


def rows(name):
    with open(f"viz/{name}", newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def finish(fig, ax, name, title, note=None):
    ax.set_title(title, loc="left", fontsize=14, fontweight="bold", pad=14)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    if note:
        fig.text(0.01, 0.01, note, fontsize=8.5, color=GREY)
    fig.tight_layout(rect=(0, 0.04 if note else 0, 1, 1))
    fig.savefig(OUT / name, dpi=150)
    plt.close(fig)


# ---- Same alert budget, different results
rule, epss = rows("budget.csv")
fig, ax = plt.subplots(figsize=(9, 5))
metrics = [("caught_before_kev", "New KEV entries flagged\nbefore CISA listed them"),
           ("precision", "Alerts that were\nreal exploitation")]
for i, (key, _) in enumerate(metrics):
    for j, (r, color) in enumerate(((rule, RED), (epss, GREY))):
        v = float(r[key]) * 100
        ax.bar(i + (j - 0.5) * 0.38, v, 0.36, color=color)
        ax.text(i + (j - 0.5) * 0.38, v + 0.5, f"{v:.1f}%", ha="center", fontsize=13, fontweight="bold")
ax.set_xticks(range(len(metrics)), [m[1] for m in metrics])
ax.set_yticks([])
ax.spines["left"].set_visible(False)
ax.legend([plt.Rectangle((0, 0), 1, 1, color=RED), plt.Rectangle((0, 0), 1, 1, color=GREY)],
          [f"2nd GitHub author posts a PoC, or Hacker News ({float(rule['alerts_per_month']):.0f} alerts/month)",
           f"EPSS reaches 0.10 ({float(epss['alerts_per_month']):.0f} alerts/month)"],
          frameon=False, loc="upper right", fontsize=10)
ax.set_ylim(0, 30)
finish(fig, ax, "head-to-head.png", "Same alert load. Nearly 3x the early catches.",
       "CVEs at most 90 days old. Real = listed in KEV within a year. Source: kev-early-warning, export_viz.py")

# ---- Three real CVEs: when each signal fired
con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
CASES = [("CVE-2024-29824", "Ivanti Endpoint Manager"), ("CVE-2023-27532", "Veeam Backup & Replication"),
         ("CVE-2025-6218", "WinRAR")]
timeline = {}
for cve, _ in CASES:
    timeline[cve] = con.execute(f"""
        WITH o AS (SELECT owner, min(created) AS cr FROM poc_repos_seen p JOIN nvd n USING (cve)
                   WHERE cve = '{cve}' AND NOT fork AND created >= n.published GROUP BY 1)
        SELECT n.published, least((SELECT cr FROM o ORDER BY cr LIMIT 1 OFFSET 1),
                                  (SELECT min(first_seen)::DATE FROM signals WHERE cve = '{cve}' AND source = 'nuclei')),
               k.date_added, x.c010
        FROM nvd n JOIN kev k USING (cve) LEFT JOIN cve_cross x USING (cve) WHERE n.cve = '{cve}'""").fetchone()
XMAX = 200
fig, ax = plt.subplots(figsize=(10, 4.6))
for y, (cve, name) in enumerate(reversed(CASES)):
    pub, alert, kev, crossed = timeline[cve]
    def d(day, pub=pub):
        return (day - pub).days
    ax.plot([0, XMAX], [y, y], color=DIM, lw=1, zorder=1)
    ax.plot([d(alert), d(kev)], [y, y], color=RED, lw=5, alpha=0.35, zorder=2, solid_capstyle="butt")
    ax.scatter(d(alert), y, s=140, marker="D", color=RED, zorder=3)
    ax.scatter(d(kev), y, s=140, marker="s", color=FG, zorder=3)
    ax.text((d(alert) + d(kev)) / 2, y + 0.22, f"{d(kev) - d(alert)} days of warning", ha="center", fontsize=10,
            color=RED, fontweight="bold")
    if d(crossed) <= XMAX:
        ax.scatter(d(crossed), y, s=140, marker="^", color=GREY, zorder=3)
    else:
        ax.annotate(f"EPSS 0.10: day {d(crossed)}", (XMAX, y), xytext=(XMAX - 2, y - 0.3), ha="right",
                    fontsize=9, color=GREY, arrowprops={"arrowstyle": "->", "color": GREY})
    ax.text(-4, y, f"{name}\n{cve}", ha="right", va="center", fontsize=10)
ax.set_xlim(0, XMAX)
ax.set_ylim(-0.7, len(CASES) - 0.3)
ax.set_yticks([])
ax.spines["left"].set_visible(False)
ax.set_xlabel("Days after the CVE went public")
ax.legend([plt.Line2D([], [], marker="D", color=RED, ls=""), plt.Line2D([], [], marker="s", color=FG, ls=""),
           plt.Line2D([], [], marker="^", color=GREY, ls="")],
          ["Rule fires", "CISA adds it to KEV", "EPSS reaches 0.10"], frameon=False, loc="upper center",
          bbox_to_anchor=(0.5, -0.2), ncol=3, fontsize=10)
finish(fig, ax, "timelines.png", "The rule fired months before CISA. EPSS fired after.",
       "Three of the longest leads, picked to show the pattern. Not the typical case. Source: post_charts.py")

# ---- EPSS moves after the listing, not before
ev = [r for r in rows("event.csv") if r["cohort"].startswith("Published")]
fig, ax = plt.subplots(figsize=(9, 4.6))
ax.plot([int(r["t"]) for r in ev], [float(r["share_ge_010"]) * 100 for r in ev], color=RED, lw=2.5)
ax.axvline(0, color=FG, lw=1, ls="--")
ax.text(1.5, 5, "CISA lists it", fontsize=10)
ax.set_xlabel("Days from KEV listing")
ax.set_ylabel("% of these CVEs with EPSS at 0.10 or more")
ax.set_ylim(0, 50)
finish(fig, ax, "epss-catches-up.png", "KEV is an EPSS input, so a listing moves the score",
       "KEV CVEs listed within 90 days of publication, point-in-time daily scores. Source: export_viz.py")

# ---- EPSS warns earlier the older the CVE
# Copied from FINDINGS.md "Warning skill" (phase2.py, lead time at 0.10 by CVE age); rerun phase2.py and update both.
AGE = [("Up to 90 days", 15.9, 12), ("90 days to 2 years", 38.3, 149), ("Over 2 years", 68.7, 356)]
fig, ax = plt.subplots(figsize=(9, 4.6))
ax.bar([a[0] for a in AGE], [a[1] for a in AGE], color=[RED, GREY, GREY], width=0.6)
for i, (_, pod, lead) in enumerate(AGE):
    ax.text(i, pod + 1.5, f"{pod:.0f}%", ha="center", fontsize=14, fontweight="bold")
    ax.text(i, pod / 2, f"median lead\n{lead} days", ha="center", va="center", fontsize=10, color=BG)
ax.set_xlabel("CVE age when CISA listed it")
ax.set_yticks([])
ax.spines["left"].set_visible(False)
ax.set_ylim(0, 80)
finish(fig, ax, "epss-by-age.png", "EPSS is strong on old bugs. New ones are the gap.",
       "Share of KEV CVEs where EPSS reached 0.10 before listing, 2022-2026, point-in-time scores. "
       "Source: phase2.py")

# ---- Honeypots see what KEV misses
gap = rows("kev_gap.csv")[:10][::-1]
head = {r["metric"]: float(r["value"]) for r in rows("headline.csv")}
fig, ax = plt.subplots(figsize=(9, 5))
labels = [r["vendor"] for r in gap]
ax.barh(labels, [int(r["not_in_kev"]) for r in gap], color=RED, label="Not in KEV")
ax.barh(labels, [int(r["in_kev"]) for r in gap], left=[int(r["not_in_kev"]) for r in gap], color=GREY,
        label="In KEV")
ax.legend(frameon=False, loc="lower right")
ax.set_xlabel("CVEs caught being exploited by Shadowserver honeypots")
finish(fig, ax, "kev-gap.png",
       f"{head['share_not_in_kev']:.0%} of exploited CVEs seen by honeypots aren't in KEV "
       f"({head['honeypot_exploited_not_in_kev']:.0f} of {head['honeypot_exploited_cves']:.0f})",
       "Vendor from the first CPE in NVD. Source: export_viz.py, Shadowserver via CIRCL vulnerability-lookup")

# ---- Where the rule works
wr = {(r["split"], r["group"]): (int(r["alerts"]), int(r["hits"])) for r in rows("where_rule.csv")}
bars = [("Critical, CVSS 9-10", wr[("CVSS 3.1 band", "9-10")]),
        ("Mapped to a product in NVD", wr[("CPE in NVD", "has CPE")]),
        ("All alerts", wr[("All", "all")]),
        ("CVSS 7-8.9", wr[("CVSS 3.1 band", "7-8.9")]),
        ("No product mapping", wr[("CPE in NVD", "no CPE")]),
        ("CVSS under 7", wr[("CVSS 3.1 band", "under 7")]),
        ("Cross-site scripting", wr[("CWE", "CWE-79")])][::-1]
fig, ax = plt.subplots(figsize=(9, 5))
vals = [h / n * 100 for _, (n, h) in bars]
ax.barh([b[0] for b in bars], vals, color=[FG if b[0] == "All alerts" else RED if v >= 17 else GREY
                                           for b, v in zip(bars, vals, strict=True)])
for i, (v, (_, (n, _h))) in enumerate(zip(vals, bars, strict=True)):
    ax.text(v + 0.4, i, f"{v:.0f}%  ({n} alerts)", va="center", fontsize=10)
ax.set_xlim(0, 32)
ax.set_xticks([])
ax.spines["bottom"].set_visible(False)
finish(fig, ax, "where-it-works.png", "Trust the alert more on critical bugs, less on XSS",
       "Share of rule alerts followed by KEV or a honeypot sighting within 180 days, 2024-11 to 2026-04. "
       "Source: vendor_rule.py")
print("charts in", OUT)
