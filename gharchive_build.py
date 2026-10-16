"""Pull hour-level GitHub events for CVE-named repos from GH Archive on ClickHouse's public playground.

Writes data/sources/gharchive/{repos,daily_activity}.csv. Repo names must contain a CVE ID;
repos that mention a CVE only in their description are not matched.

Playground coverage: 2023-01-13 to about 2024-06-04, then about 2025-09 to 2026-07-02. Nothing earlier.
GH Archive records no repository deletions (DeleteEvent covers branches and tags only).
"""
import csv
import io
import urllib.request
from collections import defaultdict
from pathlib import Path

URL = "https://play.clickhouse.com/?user=play"
OUT = Path(__file__).resolve().parent / "data" / "sources" / "gharchive"
YEARS = range(2023, 2027)
CVE = r"(?i)(CVE-\\d{4}-\\d{4,})"
QUERIES = {
    # From 2025-11 the archive has no 'repository' CreateEvents; new repos show up as a 'branch' create.
    # ponytail: after 2025-11 a new branch on an older repo also counts as creation; check the GitHub API if exact dates matter.
    "repos": """
        SELECT upper(extract(repo_name, '{cve}')) AS cve, repo_name, argMin(actor_login, created_at) AS actor_login,
               min(created_at) AS created_at_utc
        FROM github_events
        WHERE event_type = 'CreateEvent' AND match(repo_name, '{cve}')
          AND (ref_type = 'repository' OR created_at >= '2025-11-01')
          AND created_at >= '{y}-01-01' AND created_at < '{y1}-01-01'
        GROUP BY cve, repo_name ORDER BY created_at_utc""",
    "daily_activity": """
        SELECT upper(extract(repo_name, '{cve}')) AS cve, toDate(created_at) AS day,
               countIf(event_type = 'WatchEvent') AS stars, countIf(event_type = 'ForkEvent') AS forks
        FROM github_events
        WHERE event_type IN ('WatchEvent', 'ForkEvent') AND match(repo_name, '{cve}')
          AND created_at >= '{y}-01-01' AND created_at < '{y1}-01-01'
        GROUP BY cve, day ORDER BY day, cve""",
}


def run(sql):
    req = urllib.request.Request(URL, data=(sql + " FORMAT CSVWithNames").encode(), method="POST")
    with urllib.request.urlopen(req, timeout=600) as resp:
        body = resp.read().decode("utf-8")
    if body.startswith("Code:"):
        raise RuntimeError(body[:500])
    return body


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    queries = 0
    tables = {}
    for name, template in QUERIES.items():
        rows = []
        for y in YEARS:
            body = run(template.format(cve=CVE, y=y, y1=y + 1))
            queries += 1
            part = list(csv.DictReader(io.StringIO(body)))
            rows += part
            print(f"{name} {y}: {len(part)} rows")
        tables[name] = rows

    # A repo can surface in two yearly windows; keep its earliest creation.
    first = {}
    for r in tables["repos"]:
        key = (r["cve"], r["repo_name"])
        if key not in first or r["created_at_utc"] < first[key]["created_at_utc"]:
            first[key] = r
    repos = sorted(first.values(), key=lambda r: r["created_at_utc"])

    created = defaultdict(lambda: [set(), set()])
    for r in repos:
        day = created[(r["cve"], r["created_at_utc"][:10])]
        day[0].add(r["repo_name"])
        day[1].add(r["actor_login"])
    activity = {(r["cve"], r["day"]): [int(r["stars"]), int(r["forks"])] for r in tables["daily_activity"]}
    keys = sorted(set(activity) | set(created), key=lambda k: (k[1], k[0]))

    with open(OUT / "repos.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["cve", "repo_name", "actor_login", "created_at_utc"])
        w.writeheader()
        w.writerows(repos)
    with open(OUT / "daily_activity.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "day", "stars", "forks", "new_repos", "distinct_new_owners"])
        for k in keys:
            s, f = activity.get(k, [0, 0])
            repos_day, owners_day = created.get(k, [set(), set()])
            w.writerow([k[0], k[1], s, f, len(repos_day), len(owners_day)])
    print(f"repos.csv: {len(repos)} rows | daily_activity.csv: {len(keys)} rows | queries: {queries}")
    freshness = urllib.request.urlopen(urllib.request.Request(
        URL, data=b"SELECT max(created_at) FROM github_events FORMAT TSV", method="POST"), timeout=120).read().decode()
    print("dataset max(created_at):", freshness.strip())
