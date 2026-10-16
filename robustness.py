"""Robustness checks for the who-warns-first result.

PoC filters use only facts known at signal time: repo creation date, fork flag, owner,
and NVD publication date. Stars and forks are current counts, so they are not used.
"""
import json
import random
from pathlib import Path

import duckdb

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
MODEL_SWITCH_DAYS = ["2022-02-04", "2023-03-07", "2025-03-17", "2026-06-15"]
KEV_START, KEV_END, EVENT_END = "2022-01-01", "2026-10-14", "2025-10-14"
FOLLOW_UP = 365
BOOT = 1000
POC_DIR = Path("data/sources/poc-in-github")

con = duckdb.connect("data/kev.duckdb")
con.execute("SET enable_progress_bar = false")
q = lambda sql: con.execute(sql).fetchall()
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)
switches = ", ".join(f"DATE '{d}'" for d in MODEL_SWITCH_DAYS)
months = q(f"SELECT DATE '{EVENT_END}' - DATE '{KEV_START}'")[0][0] / 30.44


def load_poc_repos(table, rows):
    con.execute(f"CREATE OR REPLACE TABLE {table} (cve VARCHAR, full_name VARCHAR, owner VARCHAR, created DATE, fork BOOLEAN)")
    con.executemany(f"INSERT INTO {table} VALUES (?, ?, ?, ?, ?)", rows)


def current_snapshot_rows():
    for f in POC_DIR.glob("*/CVE-*.json"):
        for r in json.loads(f.read_text(encoding="utf-8")):
            yield (f.stem.upper(), r["full_name"], r["owner"]["login"], r["created_at"][:10], r["fork"])


def historical_snapshot_rows(repo=Path("data/sources/poc-history"), since="2021-01-01"):
    """Every repo listed in any weekly snapshot, including repos later deleted from GitHub."""
    import subprocess
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True,
                                    encoding="utf-8", check=True).stdout
    commits = git("log", "--first-parent", "--reverse", f"--since={since}", "--format=%H %cs").split("\n")
    weekly, seen_week = [], set()
    for line in filter(None, commits):
        sha, day = line.split()
        week = __import__("datetime").date.fromisoformat(day).isocalendar()[:2]
        if week not in seen_week:
            seen_week.add(week)
            weekly.append(sha)
    seen = set()
    prev = None
    for sha in weekly:
        changed = git("ls-tree", "-r", "--name-only", sha) if prev is None else \
            git("diff", "--name-only", "--diff-filter=AM", prev, sha)
        paths = [p for p in changed.split("\n") if p.endswith(".json") and "/CVE-" in p]
        prev = sha
        if not paths:
            continue
        batch = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"],
                               input="\n".join(f"{sha}:{p}" for p in paths).encode(),
                               capture_output=True, check=True).stdout
        pos = 0
        for p in paths:
            header_end = batch.index(b"\n", pos)
            size = int(batch[pos:header_end].split()[2])
            body = batch[header_end + 1:header_end + 1 + size].decode("utf-8")
            pos = header_end + 1 + size + 1
            cve = Path(p).stem.upper()
            for r in json.loads(body or "[]"):
                key = (cve, r["full_name"])
                if key not in seen:
                    seen.add(key)
                    yield (cve, r["full_name"], r["owner"]["login"], r["created_at"][:10], r.get("fork", False))


def poc_variants(table):
    """Signal date per CVE under each filter, as SQL subqueries yielding (cve, fs)."""
    clean = f"""(SELECT p.cve, p.owner, min(p.created) AS created FROM {table} p JOIN nvd n USING (cve)
                 WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2)"""
    nth = lambda k: f"""(SELECT cve, created AS fs FROM (
                          SELECT cve, created, row_number() OVER (PARTITION BY cve ORDER BY created) AS rn FROM {clean})
                        WHERE rn = {k})"""
    return {
        "poc any repo": f"(SELECT cve, min(created) AS fs FROM {table} GROUP BY cve)",
        "poc clean 1st": f"(SELECT cve, min(created) AS fs FROM {clean} GROUP BY cve)",
        "poc clean 2nd owner": nth(2),
        "poc clean 3rd owner": nth(3),
    }


def signal_sets(table):
    sets = poc_variants(table)
    for src in ("nuclei", "metasploit"):
        sets[src] = f"(SELECT cve, min(first_seen)::DATE AS fs FROM signals WHERE source = '{src}' GROUP BY cve)"
    sets["EPSS>=0.10"] = "(SELECT cve, c010 AS fs FROM cve_cross WHERE c010 > first_seen)"
    sets["EPSS>=0.50"] = "(SELECT cve, c050 AS fs FROM cve_cross WHERE c050 > first_seen)"
    return sets


def ci(values):
    """95% bootstrap interval of the mean of 0/1 outcomes, resampled by CVE."""
    if not values:
        return (0, 0, 0)
    rng = random.Random(7)
    n = len(values)
    means = sorted(sum(rng.choices(values, k=n)) / n for _ in range(BOOT))
    return (sum(values) / n, means[int(0.025 * BOOT)], means[int(0.975 * BOOT)])


def pod(src, where="TRUE"):
    """Per fresh KEV CVE: 1 if the signal fired at least one day before listing."""
    return [r[0] for r in q(f"""
        SELECT coalesce(s.fs < k.date_added, false)::INT FROM kev k JOIN nvd n USING (cve) LEFT JOIN cve_cross x USING (cve)
        LEFT JOIN {src} s USING (cve)
        WHERE k.date_added BETWEEN DATE '{KEV_START}' AND DATE '{KEV_END}' AND k.date_added NOT IN ({backfill})
          AND k.date_added - n.published <= 90 AND {where}""")]


def precision(src, extra=""):
    rows = q(f"""
        SELECT (k.date_added > s.fs AND k.date_added <= s.fs + {FOLLOW_UP})::INT FROM {src} s LEFT JOIN kev k USING (cve)
        WHERE s.fs BETWEEN DATE '{KEV_START}' AND DATE '{EVENT_END}'
          AND (k.date_added IS NULL OR k.date_added > s.fs) {extra}""")
    return [r[0] or 0 for r in rows]


def report(table, label):
    print(f"\n==== {label}")
    sets = signal_sets(table)
    print("  signal               | fresh POD [95% CI]      | matched POD (EPSS-scored) | signals/mo | precision [95% CI]")
    for name, src in sets.items():
        p, plo, phi = ci(pod(src))
        m = ci(pod(src, "x.first_seen < k.date_added"))[0]
        extra = f"AND s.fs NOT IN ({switches})" if name.startswith("EPSS") else ""
        hits = precision(src, extra)
        pr, prlo, prhi = ci(hits)
        print(f"  {name:20} | {p:5.1%} [{plo:5.1%}-{phi:5.1%}] | {m:24.1%} | {len(hits) / months:10.1f} | "
              f"{pr:5.2%} [{prlo:5.2%}-{prhi:5.2%}]")
    return sets


if __name__ == "__main__":
    load_poc_repos("poc_repos", current_snapshot_rows())
    sets = report("poc_repos", "Current PoC-in-GitHub snapshot")

    load_poc_repos("poc_repos_hist", historical_snapshot_rows())
    print("\nrepos ever listed vs listed now:", q("""
        SELECT (SELECT count(*) FROM poc_repos_hist), (SELECT count(*) FROM poc_repos),
               (SELECT count(*) FROM poc_repos_hist h WHERE NOT EXISTS
                  (SELECT 1 FROM poc_repos p WHERE p.cve = h.cve AND p.full_name = h.full_name))"""))
    con.execute("""CREATE OR REPLACE TABLE poc_repos_seen AS
                   SELECT * FROM poc_repos UNION SELECT * FROM poc_repos_hist""")
    report("poc_repos_seen", "Real-time view: current snapshot plus every repo seen in weekly history")

    print("\n==== Held-out periods: fresh POD by KEV listing year | precision by signal year")
    periods = [("2022-01-01", "2023-12-31"), ("2024-01-01", "2024-12-31"), ("2025-01-01", "2026-10-14")]
    for name in ("poc any repo", "poc clean 2nd owner", "nuclei", "metasploit", "EPSS>=0.10"):
        cells = []
        for lo, hi in periods:
            p = ci(pod(sets[name], f"k.date_added BETWEEN DATE '{lo}' AND DATE '{hi}'"))[0]
            hits = q(f"""
                SELECT avg(coalesce(k.date_added > s.fs AND k.date_added <= s.fs + {FOLLOW_UP}, false)::INT) FROM {sets[name]} s
                LEFT JOIN kev k USING (cve)
                WHERE s.fs BETWEEN DATE '{lo}' AND LEAST(DATE '{hi}', DATE '{EVENT_END}')
                  AND (k.date_added IS NULL OR k.date_added > s.fs)
                  {"AND s.fs NOT IN (" + switches + ")" if name.startswith("EPSS") else ""}""")[0][0]
            cells.append(f"{lo[:4]}-{hi[2:4]}: POD {p:5.1%} prec {hits or 0:5.2%}")
        print(f"  {name:20} | " + " | ".join(cells))

    print("\n==== Combined rules (fresh POD | signals/mo | precision)")
    poc = sets["poc any repo"]
    combos = {
        "poc AND epss>=0.01 on poc day": f"""(SELECT s.cve, s.fs FROM {poc} s JOIN epss e ON e.cve = s.cve AND e.day = s.fs
                                              WHERE e.epss >= 0.01)""",
        "poc OR epss>=0.10 (first of)": f"""(SELECT cve, min(fs) AS fs FROM (SELECT * FROM {poc} UNION ALL
                                             SELECT * FROM {sets['EPSS>=0.10']}) GROUP BY cve)""",
        "poc OR nuclei OR metasploit": f"""(SELECT cve, min(fs) AS fs FROM (SELECT * FROM {poc} UNION ALL
                                            SELECT * FROM {sets['nuclei']} UNION ALL SELECT * FROM {sets['metasploit']})
                                            GROUP BY cve)""",
    }
    for name, src in combos.items():
        hits = precision(src)
        print(f"  {name:30} | {ci(pod(src))[0]:5.1%} | {len(hits) / months:7.1f} | {ci(hits)[0]:5.2%}")
