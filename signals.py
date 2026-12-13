"""Extract first-seen timestamps per CVE from public exploit and vendor sources into data/kev.duckdb.

Table signals(cve, source, first_seen TIMESTAMP, detail).
"""
import csv
import json
import re
import subprocess
from collections import defaultdict
from datetime import date
from pathlib import Path

import duckdb

SRC = Path(__file__).parent / "data" / "sources"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def keep_earliest(store, cve, ts, detail=""):
    cve = cve.upper()
    if cve not in store or ts < store[cve][0]:
        store[cve] = (ts, detail)


def git_adds(repo, pathspec):
    """Yield (commit_time, added_path) along main's first-parent history, so a file counts from when it landed."""
    out = subprocess.run(
        # --no-renames: rename detection needs file contents, which the blob-less clone fetches one by one.
        ["git", "-C", str(repo), "log", "--first-parent", "--no-renames", "--diff-filter=A", "--name-only",
         "--format=@%cI", "--", pathspec],
        capture_output=True, text=True, encoding="utf-8", check=True).stdout
    ts = None
    for line in out.splitlines():
        if line.startswith("@"):
            ts = line[1:]
        elif line:
            yield ts, line


def nuclei():
    store = {}
    for ts, path in git_adds(SRC / "nuclei-templates", "*.yaml"):
        m = CVE_RE.search(Path(path).name)
        if m:
            keep_earliest(store, m.group(0), ts, path)
    return store


def metasploit():
    repo = SRC / "metasploit"
    meta = json.loads(subprocess.run(["git", "-C", str(repo), "show", "HEAD:db/modules_metadata_base.json"],
                                     capture_output=True, text=True, encoding="utf-8", check=True).stdout)
    cves_by_name = defaultdict(set)
    for mod in meta.values():
        name = Path(mod["path"]).name
        for ref in mod.get("references", []):
            if ref.upper().startswith("CVE-"):
                cves_by_name[name].add(ref.upper())
    # Modules move between directories; the earliest add of the same file name approximates the original add date.
    first_add = {}
    for ts, path in git_adds(repo, "modules/"):
        name = Path(path).name
        if name not in first_add or ts < first_add[name]:
            first_add[name] = ts
    store = {}
    for name, cves in cves_by_name.items():
        if name in first_add:
            for cve in cves:
                keep_earliest(store, cve, first_add[name], name)
    return store


def poc_in_github():
    store = {}
    for f in (SRC / "poc-in-github").glob("*/CVE-*.json"):
        repos = json.loads(f.read_text(encoding="utf-8"))
        if repos:
            first = min(repos, key=lambda r: r["created_at"])
            keep_earliest(store, f.stem, first["created_at"], first["full_name"])
    return store


def current_snapshot_rows(poc_dir=SRC / "poc-in-github", years="*"):
    """(cve, full_name, owner, created, fork) for every repo in a PoC-in-GitHub checkout."""
    for f in poc_dir.glob(f"{years}/CVE-*.json"):
        for r in json.loads(f.read_text(encoding="utf-8")):
            yield (f.stem.upper(), r["full_name"], r["owner"]["login"], r["created_at"][:10], r["fork"])


def historical_snapshot_rows(repo=SRC / "poc-history", since="2021-01-01"):
    """Every repo listed in any weekly snapshot, including repos later deleted from GitHub."""
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True,
                                    encoding="utf-8", check=True).stdout
    commits = git("log", "--first-parent", "--reverse", f"--since={since}", "--format=%H %cs").split("\n")
    weekly, seen_week = [], set()
    for line in filter(None, commits):
        sha, day = line.split()
        week = date.fromisoformat(day).isocalendar()[:2]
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


def exploitdb():
    store = {}
    with open(SRC / "exploitdb_files_exploits.csv", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            for cve in CVE_RE.findall(row.get("codes") or ""):
                keep_earliest(store, cve, row["date_published"], row["id"])
    return store


def msrc():
    store = {}
    for f in sorted((SRC / "msrc").glob("[0-9][0-9][0-9][0-9]-*.json")):
        doc = json.loads(f.read_text(encoding="utf-8"))
        for v in doc.get("Vulnerability") or []:
            threats = v.get("Threats") or []
            if not any("Exploited:Yes" in ((t.get("Description") or {}).get("Value") or "") for t in threats):
                continue
            revs = sorted(v.get("RevisionHistory") or [], key=lambda r: r["Date"])
            if not revs:
                continue
            # The flag carries no date; a later revision that mentions exploitation marks a No -> Yes flip.
            flip = next((r for r in revs[1:] if "exploit" in ((r.get("Description") or {}).get("Value") or "").lower()), None)
            rev = flip or revs[0]
            keep_earliest(store, v["CVE"], rev["Date"], "revision" if flip else "initial")
    return store


def project_zero():
    store = {}
    with open(SRC / "p0_itw.csv", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if CVE_RE.fullmatch(row["CVE"].strip()) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["Date Patched"].strip()):
                keep_earliest(store, row["CVE"].strip(), row["Date Patched"].strip(), row["Vendor"])
    return store


def hacker_news():
    store = {}
    for f in (SRC / "hn").glob("*.jsonl"):
        for line in f.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            keep_earliest(store, r["cve"], r["created_at"], r["type"])
    return store


SOURCES = {"nuclei": nuclei, "metasploit": metasploit, "poc_github": poc_in_github,
           "exploitdb": exploitdb, "msrc_itw": msrc, "p0_itw": project_zero, "hn": hacker_news}

if __name__ == "__main__":
    rows = []
    for name, fn in SOURCES.items():
        store = fn()
        print(f"{name}: {len(store)} CVEs")
        rows += [(cve, name, ts, detail) for cve, (ts, detail) in store.items()]
    con = duckdb.connect("data/kev.duckdb", config={"TimeZone": "UTC"})
    con.execute("CREATE OR REPLACE TABLE signals (cve VARCHAR, source VARCHAR, first_seen TIMESTAMPTZ, detail VARCHAR)")
    con.executemany("INSERT INTO signals VALUES (?, ?, ?, ?)", rows)
    print(con.execute("""
        SELECT source, count(*), min(first_seen)::DATE, max(first_seen)::DATE,
               count(*) FILTER (cve IN (SELECT cve FROM kev)) AS in_kev
        FROM signals GROUP BY 1 ORDER BY 1""").fetchall())
