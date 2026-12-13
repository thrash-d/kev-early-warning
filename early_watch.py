"""Live test of the alert rule pre-registered in FINDINGS.md under "Live watch".

Run from the repo root on any day; each run picks up where the last one stopped. A run refreshes the
public inputs, adds new alerts to watch/alerts.csv, rescores every alert against KEV and Shadowserver
honeypot sightings, and rewrites watch/status.md. Working state lives in watch/state/, which is
committed so a GitHub Actions run can pick it up. Downloads go to data/watch/, which git ignores, and
the study's own inputs under data/ stay at their cutoff.

Fixed before the first run:
  rule: first nuclei template or 2nd-owner PoC repo.
  epss: first EPSS >= 0.10, skipping model-switch days. This is the comparison arm.
Added on 2026-10-16, after the first run and before any outcome (FINDINGS.md, "Live watch"):
  poc_or_hn: first 2nd-owner PoC repo or Hacker News mention, the rule the write-up leads with.
  epss_0.05, epss_0.03, epss_0.02: lower EPSS thresholds, so one EPSS arm can match the rule's volume.
  The rule rows filtered to CVSS 3.1 of 7 or more (or none) and a CWE other than CWE-79.
  EPSS arms also skip recalibration storms, days with more first crossings of a threshold than STORM allows.
Every arm requires the CVE to be at most 90 days past NVD publication and not yet in KEV or sighted.

Optional: list products or vendors in watch/products.txt, one per line. Matching alerts go to
watch/mine.md, which git ignores. The list never changes which alerts count.
"""
import csv
import gzip
import json
import re
import subprocess
import urllib.error
import urllib.request
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from itertools import pairwise
from pathlib import Path

from circl_build import API, FIELDS, family
from hn_fetch import fetch_day
from ingest import nvd_rows
from signals import SRC, current_snapshot_rows, historical_snapshot_rows, nuclei

START = date(2026, 10, 16)
RUN_DAYS, MAX_AGE, FOLLOW_UP = 90, 90, 180
EPSS_ARMS = {0.10: "epss", 0.05: "epss_0.05", 0.03: "epss_0.03", 0.02: "epss_0.02"}
# A day with more first crossings of a threshold than this is a recalibration storm and raises no alerts at that
# threshold. Fixed on 2026-10-16 before any outcome: ten times the median daily count, 2026-07-08 to 2026-10-15.
STORM = {0.10: 30, 0.05: 50, 0.03: 90, 0.02: 130}
WINDOW = START - timedelta(days=100)  # oldest publication date an alert can need
ROOT = Path(__file__).parent
OUT = ROOT / "watch"
STATE, CACHE = OUT / "state", ROOT / "data" / "watch"
POC_REPO = SRC / "poc-history"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{}.csv.gz"
NVD_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
LEDGER = ["cve", "arm", "trigger", "signal_date", "detected", "published"]
NVD_FIELDS = ["cve", "published", "cpe_vendor", "cpe_product", "cvss31", "cwe", "description"]
# Study baselines: alerts per month, precision KEV or honeypot (180 days). honeypot.py; the filtered row vendor_rule.py.
# The epss baseline skips model-switch days as the arm does. Lower EPSS thresholds have none: v5 scores on another scale.
EXPECTED = {"rule": (40.9, 0.1702), "poc_or_hn": (36.1, 0.1132), "rule, CVSS 7+ not XSS": (30.1, 0.204),
            "epss": (32.1, 0.0772)}


def utc_day(ts):
    return datetime.fromisoformat(ts).astimezone(timezone.utc).date()


def second_owner(repos, published):
    """Creation day of the 2nd distinct owner's non-fork repo created on or after publication."""
    first = {}
    for owner, created, fork in repos:
        if not fork and created >= published and (owner not in first or created < first[owner]):
            first[owner] = created
    days = sorted(first.values())
    return days[1] if len(days) > 1 else None


def qualifies(day, published, kev_day, sighted_day):
    """The shared alert conditions: in the run window, CVE young enough, outcome not already known."""
    return (day >= START and (day - published).days <= MAX_AGE
            and (kev_day is None or kev_day > day) and (sighted_day is None or sighted_day > day))


def hit(day, outcome_day):
    return outcome_day is not None and day < outcome_day <= day + timedelta(days=FOLLOW_UP)


def severe(nvd_row):
    """The filter added after vendor_rule.py: CVSS 3.1 of 7 or more, or none yet, and not XSS."""
    cvss = nvd_row.get("cvss31")
    return (not cvss or float(cvss) >= 7) and nvd_row.get("cwe") != "CWE-79"


def wilson(k, n, z=1.96):
    """95% Wilson interval for k hits in n alerts."""
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return mid - half, mid + half


def matched_epss_arm(counts, arm="rule"):
    """The EPSS arm whose alert count is closest to the given arm's; a tie goes to the higher threshold."""
    return min(EPSS_ARMS, key=lambda t: (abs(counts.get(EPSS_ARMS[t], 0) - counts.get(arm, 0)), -t))


def fetch(url, dest):
    with urllib.request.urlopen(url, timeout=300) as resp:
        dest.write_bytes(resp.read())


def git_pull(repo):
    subprocess.run(["git", "-C", str(repo), "pull", "-q", "--ff-only"], check=True)


def read_csv(path):
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(fields)
        w.writerows(rows)


# ---- Inputs

def refresh_nvd(state, today):
    """Merge NVD data into watch/state/nvd.csv: yearly feeds weekly, the recent feed every run."""
    nvd = {r["cve"]: r for r in read_csv(STATE / "nvd.csv")}
    files = []
    if "nvd_full" not in state:
        files = [ROOT / "data" / "nvd" / f"nvdcve-2.0-{y}.json.gz" for y in sorted({WINDOW.year, START.year})]
    elif date.fromisoformat(state["nvd_full"]) <= today - timedelta(days=7):
        for y in sorted({(today - timedelta(days=MAX_AGE + 10)).year, today.year}):
            fetch(NVD_URL.format(y), CACHE / f"nvd-{y}.json.gz")
            files.append(CACHE / f"nvd-{y}.json.gz")
    if files:
        state["nvd_full"] = str(today)
    fetch(NVD_URL.format("recent"), CACHE / "nvd-recent.json.gz")
    files.append(CACHE / "nvd-recent.json.gz")
    for row in nvd_rows(files, description=True):
        if row[1] >= str(WINDOW):
            nvd[row[0]] = {"cve": row[0], "published": row[1], "cpe_vendor": row[7] or "", "cpe_product": row[8] or "",
                           "cvss31": row[3] or "", "cwe": row[6] or "", "description": row[9]}
    return nvd


def save_nvd(nvd, alerted):
    """Descriptions are kept only for alerted CVEs, which keeps the committed file small."""
    write_csv(STATE / "nvd.csv", NVD_FIELDS,
              [[r.get(f, "") if f != "description" or c in alerted else "" for f in NVD_FIELDS]
               for c, r in nvd.items()])


def refresh_honeypot(state, today):
    """First Shadowserver honeypot sighting per CVE, seeded from circl_sightings.csv, topped up from the API."""
    path = STATE / "honeypot.csv"
    if "circl_from" in state:
        first = {r["cve"]: r["first_day"] for r in read_csv(path)}
    else:
        rows = [r for r in read_csv(SRC / "circl_sightings.csv")
                if r["type"] == "exploited" and r["source_family"] == "shadowserver_honeypot"]
        first = {r["cve"]: r["first_ts"][:10] for r in rows}
        state["circl_from"] = max(r["last_ts"][:10] for r in rows)
    page = 1
    while True:
        req = urllib.request.Request(API.format(state["circl_from"], page) + "&type=exploited",
                                     headers={"X-Fields": FIELDS})
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read())
        for r in data["data"]:
            cve, day = (r.get("vulnerability") or "").upper(), r["creation_timestamp"][:10]
            if cve.startswith("CVE-") and family(r.get("source")) == "shadowserver_honeypot":
                first[cve] = min(first.get(cve, day), day)
        if page * 200 >= data["metadata"]["count"] or not data["data"]:
            break
        page += 1
    state["circl_from"] = str(today - timedelta(days=1))
    write_csv(path, ["cve", "first_day"], sorted(first.items()))
    return {c: date.fromisoformat(d) for c, d in first.items()}


def refresh_poc(nvd):
    """Every PoC repo ever seen for recent CVEs, so repos deleted later still count, as in robustness.py."""
    path = STATE / "poc_seen.csv"
    if path.exists():
        rows = {(r["cve"], r["full_name"]): r for r in read_csv(path)}
        # PoC-in-GitHub files sit under the CVE ID's year, which can predate publication.
        new = (r for y in sorted({c.split("-")[1] for c in nvd}) for r in current_snapshot_rows(POC_REPO, years=y))
    else:
        rows = {}
        new = historical_snapshot_rows(POC_REPO, since=str(WINDOW))
    for cve, name, owner, created, fork in new:
        if created >= str(WINDOW) and (cve, name) not in rows:
            rows[(cve, name)] = {"cve": cve, "full_name": name, "owner": owner, "created": created, "fork": fork}
    write_csv(path, ["cve", "full_name", "owner", "created", "fork"], [r.values() for r in rows.values()])
    by_cve = {}
    for r in rows.values():
        fork = r["fork"] in (True, "True")
        by_cve.setdefault(r["cve"], []).append((r["owner"], date.fromisoformat(r["created"]), fork))
    return by_cve


def epss_file(day):
    """The day's EPSS file from the study's folder or the download cache, fetched if neither has it."""
    name = f"epss_scores-{day}.csv.gz"
    study = ROOT / "data" / "epss" / name
    if study.exists():
        return study
    dest = CACHE / "epss" / name
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        fetch(EPSS_URL.format(day), dest)
    return dest


def read_epss(path):
    """(model version, {cve: score}) from one daily file."""
    with gzip.open(path, "rt") as fh:
        model = re.search(r"model_version:([^,]+)", fh.readline()).group(1)
        return model, {r["cve"]: float(r["epss"]) for r in csv.DictReader(fh)}


def refresh_epss(today):
    """Read EPSS days after the last recorded one; returns first crossings and days to skip, per threshold.

    watch/state/epss_cross.csv holds each CVE's first day at or above each threshold. "x" marks a CVE
    already at or above it on its first scored day, or on the window's first day, so it never alerts there.
    """
    models = {date.fromisoformat(r["day"]): r["model"] for r in read_csv(STATE / "epss_models.csv")}
    cols = [f"t{t:.2f}" for t in EPSS_ARMS]
    cross = {r["cve"]: {c: r[c] for c in cols if r[c]} for r in read_csv(STATE / "epss_cross.csv")}
    last = max(models)
    seen = read_epss(epss_file(last))[1].keys()
    day = last + timedelta(days=1)
    while day <= today:
        try:
            models[day], scores = read_epss(epss_file(day))
        except urllib.error.HTTPError as e:
            if e.code not in (403, 404):  # S3 answers 403 for a file not posted yet
                raise
            if day >= today - timedelta(days=3):
                break
            day += timedelta(days=1)  # EPSS skips the odd day for good
            continue
        for cve, score in scores.items():
            for t, c in zip(EPSS_ARMS, cols, strict=True):
                if score >= t and c not in cross.get(cve, {}):
                    cross.setdefault(cve, {})[c] = str(day) if cve in seen else "x"
        seen = scores.keys()
        day += timedelta(days=1)
    write_csv(STATE / "epss_models.csv", ["day", "model"], sorted(models.items()))
    write_csv(STATE / "epss_cross.csv", ["cve", *cols],
              [[cve, *(x.get(c, "") for c in cols)] for cve, x in sorted(cross.items())])
    days = sorted(models)
    switches = {d for prev, d in pairwise(days) if models[d] != models[prev]}
    firsts = {t: {cve: date.fromisoformat(x[c]) for cve, x in cross.items() if x.get(c, "x") != "x"}
              for t, c in zip(EPSS_ARMS, cols, strict=True)}
    skip = {t: switches | {d for d, n in Counter(f.values()).items() if n > STORM[t]} for t, f in firsts.items()}
    return firsts, skip, days[-1], models[days[-1]]


def refresh_hn(state, today):
    """First Hacker News mention per CVE: seeded from the study's data/sources/hn/, then fetched day by day."""
    path = STATE / "hn.csv"
    if path.exists():
        first = {r["cve"]: r["first_day"] for r in read_csv(path)}
    else:
        first = {}
        for f in sorted((SRC / "hn").glob("*.jsonl")):
            if f.stem >= str(WINDOW):
                for line in f.read_text(encoding="utf-8").splitlines():
                    r = json.loads(line)
                    first[r["cve"]] = min(first.get(r["cve"], r["created_at"][:10]), r["created_at"][:10])
                state["hn_through"] = f.stem
    day = date.fromisoformat(state["hn_through"]) + timedelta(days=1)
    while day <= today:
        for r in fetch_day(day):
            first[r["cve"]] = min(first.get(r["cve"], r["created_at"][:10]), r["created_at"][:10])
        if day < today:  # today is still filling up, so it is fetched again next run
            state["hn_through"] = str(day)
        day += timedelta(days=1)
    write_csv(path, ["cve", "first_day"], sorted(first.items()))
    return {c: date.fromisoformat(d) for c, d in first.items()}


def load_kev():
    fetch(KEV_URL, CACHE / "kev.json")
    vulns = json.loads((CACHE / "kev.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return {v["cveID"]: date.fromisoformat(v["dateAdded"]) for v in vulns}


# ---- Alerts and scoring

def earliest(*signals):
    """Per CVE, the earliest (day, trigger) across signal dicts of {cve: (day, trigger)}."""
    out = {}
    for sig in signals:
        for cve, v in sig.items():
            if cve not in out or v[0] < out[cve][0]:
                out[cve] = v
    return out


def new_alerts(nvd, kev, sighted, owners, nuc, hn, epss_cross, skip):
    pub = {c: date.fromisoformat(r["published"]) for c, r in nvd.items()}
    nu = {cve: (utc_day(ts[0]), "nuclei") for cve, ts in nuc.items()}
    o2 = {cve: (d, "poc_2nd_owner") for cve, repos in owners.items()
          if cve in pub and (d := second_owner(repos, pub[cve]))}
    arms = {"rule": earliest(nu, o2), "poc_or_hn": earliest(o2, {c: (d, "hn") for c, d in hn.items()})}
    for t, arm in EPSS_ARMS.items():
        arms[arm] = {c: (d, f"epss_{t:.2f}") for c, d in epss_cross[t].items() if d not in skip[t]}
    for arm, signals in arms.items():
        for cve, (day, trigger) in signals.items():
            if cve in pub and qualifies(day, pub[cve], kev.get(cve), sighted.get(cve)):
                yield cve, arm, trigger, day, pub[cve]


def score(alert, kev, sighted, today):
    day = date.fromisoformat(alert["signal_date"])
    k, h = kev.get(alert["cve"]), sighted.get(alert["cve"])
    either = hit(day, k) or hit(day, h)
    return {"kev_date": k or "", "honeypot_date": h or "",
            "hit": "yes" if either else ("no" if today > day + timedelta(days=FOLLOW_UP) else "pending"),
            "hit_kev": hit(day, k)}


def status(alerts, today, epss_day, epss_model, nvd):
    days = (min(today, START + timedelta(days=RUN_DAYS - 1)) - START).days + 1
    end_run, end_score = START + timedelta(days=RUN_DAYS - 1), START + timedelta(days=RUN_DAYS - 1 + FOLLOW_UP)
    lines = ["# Live watch status", "",
             f"Last run {today}. Started {START}; alerts count through {end_run}, final scoring {end_score}.",
             (f"EPSS through {epss_day} ({epss_model}). Rule, arms and baselines are in `FINDINGS.md` under "
              "\"Live watch\". `early_watch.py` writes this file."), "",
             ("| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | "
              "Precision, matured | Study: per month, precision |"),
             "|---|---|---|---|---|---|---|---|"]
    names = ["rule", "poc_or_hn", *EPSS_ARMS.values()]
    arms = {arm: [a for a in alerts if a["arm"] == arm] for arm in names}
    arms["rule, CVSS 7+ not XSS"] = [a for a in arms["rule"] if severe(nvd.get(a["cve"], {}))]
    for arm, rows in arms.items():
        kev_hits = sum(a["hit_kev"] for a in rows)
        hits = sum(a["hit"] == "yes" for a in rows)
        # Matured means the full follow-up has passed, the same cut score() uses for "no". An early
        # hit stays in "Hits so far" until then, or precision would divide hits by hits.
        matured = [a for a in rows if today > date.fromisoformat(a["signal_date"]) + timedelta(days=FOLLOW_UP)]
        prec = "n/a"
        if matured:
            k = sum(a["hit"] == "yes" for a in matured)
            lo, hi = wilson(k, len(matured))
            prec = f"{k / len(matured):.1%} [{lo:.1%}-{hi:.1%}]"
        per_month = f"{len(rows) / days * 30.44:.1f}" if days >= 14 else "n/a"
        e = f"{EXPECTED[arm][0]}, {EXPECTED[arm][1]:.1%}" if arm in EXPECTED else "n/a"
        lines.append(f"| {arm} | {len(rows)} | {per_month} | {kev_hits} | {hits} | {len(matured)} | {prec} | {e} |")
    counts = {arm: len(rows) for arm, rows in arms.items()}
    lines += ["", (f"EPSS arm closest in volume so far: {EPSS_ARMS[matched_epss_arm(counts)]} for rule, "
                   f"{EPSS_ARMS[matched_epss_arm(counts, 'poc_or_hn')]} for poc_or_hn. The verdict compares each "
                   "with whichever EPSS arm is closest to it at the end of the run."),
              "", ("Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. "
                   "Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on "
                   "2026-10-16 before any outcome; see `FINDINGS.md`."),
              "", "Recent alerts:", "",
              "| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |", "|---|---|---|---|---|---|---|"]
    for a in sorted(alerts, key=lambda a: a["signal_date"], reverse=True)[:40]:
        lines.append(f"| {a['cve']} | {a['arm']} | {a['trigger']} | {a['signal_date']} | {a['published']} | "
                     f"{a['kev_date']} | {a['honeypot_date']} |")
    (OUT / "status.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    products = OUT / "products.txt"
    if products.exists():
        terms = [t.strip() for t in products.read_text(encoding="utf-8").splitlines() if t.strip()]
        pattern = re.compile("|".join(rf"\b{re.escape(t)}\b" for t in terms), re.IGNORECASE) if terms else None
        mine = ["# Alerts for listed products", "", "| CVE | Arm | Signal | Matched | Description |",
                "|---|---|---|---|---|"]
        for a in sorted(alerts, key=lambda a: a["signal_date"], reverse=True):
            r = nvd.get(a["cve"], {})
            text = " ".join((r.get("cpe_vendor", ""), r.get("cpe_product", ""), r.get("description", "")))
            m = pattern.search(text) if pattern else None
            if m:
                desc = r.get("description", "")[:160].replace("|", "/")
                mine.append(f"| {a['cve']} | {a['arm']} | {a['signal_date']} | {m.group(0)} | {desc} |")
        (OUT / "mine.md").write_text("\n".join(mine) + "\n", encoding="utf-8")


def selftest():
    d = date.fromisoformat
    assert second_owner([("a", d("2026-10-01"), False), ("a", d("2026-10-02"), False),
                         ("b", d("2026-10-05"), True), ("c", d("2026-10-07"), False)], d("2026-09-30")) == d("2026-10-07")
    assert second_owner([("a", d("2026-09-01"), False), ("b", d("2026-10-02"), False)], d("2026-09-30")) is None
    assert qualifies(START, START - timedelta(days=90), None, None)
    assert not qualifies(START, START - timedelta(days=91), None, None)
    assert not qualifies(START, START, START, None)
    assert not qualifies(START - timedelta(days=1), START - timedelta(days=5), None, None)
    assert hit(START, START + timedelta(days=180)) and not hit(START, START + timedelta(days=181))
    assert not hit(START, START) and not hit(START, None)
    assert severe({}) and severe({"cvss31": "7.0", "cwe": "CWE-89"})
    assert not severe({"cvss31": "6.9"}) and not severe({"cvss31": "9.8", "cwe": "CWE-79"})
    lo, hi = wilson(17, 100)
    assert 0.10 < lo < 0.17 < hi < 0.26
    assert EPSS_ARMS[matched_epss_arm({"rule": 80, "epss": 5, "epss_0.05": 40, "epss_0.03": 120})] == "epss_0.05"
    assert EPSS_ARMS[matched_epss_arm({"rule": 80, "epss_0.05": 60, "epss_0.03": 100})] == "epss_0.05"
    assert EPSS_ARMS[matched_epss_arm({"poc_or_hn": 3, "epss": 2, "epss_0.05": 9}, "poc_or_hn")] == "epss"
    assert earliest({"a": (d("2026-10-02"), "x")}, {"a": (d("2026-10-01"), "y")}) == {"a": (d("2026-10-01"), "y")}


if __name__ == "__main__":
    selftest()
    STATE.mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).date()
    state_path = STATE / "state.json"
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    git_pull(POC_REPO)
    git_pull(SRC / "nuclei-templates")
    kev = load_kev()
    nvd = refresh_nvd(state, today)
    sighted = refresh_honeypot(state, today)
    owners = refresh_poc(nvd)
    hn = refresh_hn(state, today)
    epss_cross, skip, epss_day, epss_model = refresh_epss(today)
    nuc = nuclei()

    alerts = read_csv(OUT / "alerts.csv")
    known = {(a["cve"], a["arm"]) for a in alerts}
    added = 0
    for cve, arm, trigger, day, published in new_alerts(nvd, kev, sighted, owners, nuc, hn, epss_cross, skip):
        if (cve, arm) not in known and day <= START + timedelta(days=RUN_DAYS - 1):
            alerts.append({"cve": cve, "arm": arm, "trigger": trigger, "signal_date": str(day),
                           "detected": str(today), "published": str(published)})
            added += 1
    for a in alerts:
        a.update(score(a, kev, sighted, today))
    alerts.sort(key=lambda a: (a["signal_date"], a["arm"], a["cve"]))
    OUT.mkdir(exist_ok=True)
    fields = LEDGER + ["kev_date", "honeypot_date", "hit"]
    write_csv(OUT / "alerts.csv", fields, [[a[f] for f in fields] for a in alerts])
    status(alerts, today, epss_day, epss_model, nvd)
    save_nvd(nvd, {a["cve"] for a in alerts})
    state["last_run"] = str(today)
    state_path.write_text(json.dumps(state, indent=1))
    print(f"{added} new alerts, {len(alerts)} total. See watch/status.md.")
