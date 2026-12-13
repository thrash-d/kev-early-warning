"""Kaplan-Meier time from a warning to KEV listing, so recent warnings count as censored rather than as misses.

Warnings are fresh-CVE signals from 2022-01-01 to the data end: CVE at most 90 days old, not yet in KEV.
A warning without a listing is censored at the data end. The curve gives the share listed by day t.
"""
import duckdb
import numpy as np

MODEL_SWITCH_DAYS = ["2022-02-04", "2023-03-07", "2025-03-17", "2026-06-15"]
SIGNAL_START, DATA_END = "2022-01-01", "2026-10-14"
HORIZONS = [30, 90, 180, 365, 730]

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
switches = ", ".join(f"DATE '{d}'" for d in MODEL_SWITCH_DAYS)

# owner2 duplicated in rigor.py and hn_eval.py; change all together.
signals = {
    "PoC 2nd owner": """(WITH c AS (SELECT p.cve, p.owner, min(p.created) AS created FROM poc_repos_seen p JOIN nvd n USING (cve)
                                    WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2),
                              r AS (SELECT *, row_number() OVER (PARTITION BY cve ORDER BY created) AS rn FROM c)
                         SELECT cve, created AS fs FROM r WHERE rn = 2)""",
    "PoC any repo": "(SELECT cve, min(created) AS fs FROM poc_repos_seen GROUP BY cve)",
    "nuclei template": "(SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source = 'nuclei' GROUP BY cve)",
    "EPSS >= 0.10": f"(SELECT cve, c010 AS fs FROM cve_cross WHERE c010 > first_seen AND c010 NOT IN ({switches}))",
    "EPSS >= 0.50": f"(SELECT cve, c050 AS fs FROM cve_cross WHERE c050 > first_seen AND c050 NOT IN ({switches}))",
}


def km(time, event, horizons):
    """Cumulative incidence 1 - S(t) at each horizon from the Kaplan-Meier product."""
    order = np.lexsort((~event, time))
    time, event = time[order], event[order]
    at_risk = len(time) - np.arange(len(time))
    s = np.cumprod(np.where(event, 1 - 1 / at_risk, 1.0))
    return [1 - (s[time <= h][-1] if (time <= h).any() else 1.0) for h in horizons]


assert np.allclose(km(np.array([1, 2, 3, 4]), np.array([True, False, True, False]), [1, 3]), [0.25, 1 - 0.75 * 0.5])

print(f"== Share of fresh-CVE warnings listed in KEV by day t, Kaplan-Meier, signals {SIGNAL_START} to {DATA_END}")
print("   signal           |      n | listed | " + " | ".join(f"{h:>5}d" for h in HORIZONS) + " | naive 365d")
for name, src in signals.items():
    rows = con.execute(f"""
        SELECT coalesce(least(k.date_added, DATE '{DATA_END}'), DATE '{DATA_END}') - s.fs,
               coalesce(k.date_added <= DATE '{DATA_END}', false)
        FROM {src} s JOIN nvd n USING (cve) LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{SIGNAL_START}' AND DATE '{DATA_END}' AND s.fs - n.published <= 90
          AND (k.date_added IS NULL OR k.date_added > s.fs)""").fetchall()
    t = np.array([r[0] for r in rows])
    e = np.array([r[1] for r in rows])
    naive = ((e & (t <= 365)).sum() / len(t))
    print(f"   {name:16} | {len(t):6} | {e.sum():6} | " + " | ".join(f"{x:6.2%}" for x in km(t, e, HORIZONS))
          + f" | {naive:6.2%}")
