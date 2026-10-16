"""Live test of the alert rule pre-registered in FINDINGS.md under "Live watch".

Run from the repo root on any day; each run picks up where the last one stopped. A run refreshes the
public inputs, adds new alerts to watch/alerts.csv, rescores every alert against KEV and Shadowserver
honeypot sightings, and rewrites watch/status.md. Working state lives in watch/state/, which is
committed so a GitHub Actions run can pick it up. Downloads go to data/watch/, which git ignores, and
the study's own inputs under data/ stay at their cutoff.

Both arms were fixed before the first run.
  rule: first nuclei template or 2nd-owner PoC repo.
  epss: first EPSS >= 0.10, skipping model-switch days. This is the comparison arm.
Both require the CVE to be at most 90 days past NVD publication and not yet in KEV or sighted.
status.md also reports rule alerts with CVSS 3.1 of 7 or more (or none) and a CWE other than
CWE-79, added on 2026-10-16 after the backtest in vendor_rule.py. It uses NVD's current values.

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
from datetime import date, datetime, timedelta, timezone
from itertools import pairwise
from pathlib import Path

import duckdb

from circl_build import API, FIELDS, family
from ingest import nvd_rows
from signals import SRC, current_snapshot_rows, historical_snapshot_rows, nuclei

START = date(2026, 10, 16)
RUN_DAYS, MAX_AGE, FOLLOW_UP, EPSS_T = 90, 90, 180, 0.10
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
EXPECTED = {"rule": (40.8, 0.1678), "epss": (36.5, 0.0787), "rule, CVSS 7+ not XSS": (30.1, 0.203)}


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
    """Read EPSS days after the last recorded one; returns first crossings and model-switch days.

    watch/state/epss_cross.csv holds each CVE's first day at or above the threshold. An empty day marks
    a CVE already at or above it on its first scored day, or on the window's first day, so it never alerts.
    """
    models = {date.fromisoformat(r["day"]): r["model"] for r in read_csv(STATE / "epss_models.csv")}
    cross = {r["cve"]: r["crossed"] for r in read_csv(STATE / "epss_cross.csv")}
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
            if score >= EPSS_T and cve not in cross:
                cross[cve] = str(day) if cve in seen else ""
        seen = scores.keys()
        day += timedelta(days=1)
    write_csv(STATE / "epss_models.csv", ["day", "model"], sorted(models.items()))
    write_csv(STATE / "epss_cross.csv", ["cve", "crossed"], sorted(cross.items()))
    days = sorted(models)
    switches = {d for prev, d in pairwise(days) if models[d] != models[prev]}
    return {c: date.fromisoformat(d) for c, d in cross.items() if d}, switches, days[-1], models[days[-1]]


def load_kev():
    fetch(KEV_URL, CACHE / "kev.json")
    vulns = json.loads((CACHE / "kev.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return {v["cveID"]: date.fromisoformat(v["dateAdded"]) for v in vulns}


# ---- Alerts and scoring

def new_alerts(nvd, kev, sighted, owners, nuc, epss_cross, switches):
    pub = {c: date.fromisoformat(r["published"]) for c, r in nvd.items()}
    rule = {}
    for cve, ts in nuc.items():
        rule[cve] = (utc_day(ts[0]), "nuclei")
    for cve, repos in owners.items():
        if cve in pub:
            d = second_owner(repos, pub[cve])
            if d and (cve not in rule or d < rule[cve][0]):
                rule[cve] = (d, "poc_2nd_owner")
    epss = {c: (d, "epss_0.10") for c, d in epss_cross.items() if d not in switches}
    for arm, signals in (("rule", rule), ("epss", epss)):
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
    arms = {arm: [a for a in alerts if a["arm"] == arm] for arm in ("rule", "epss")}
    arms["rule, CVSS 7+ not XSS"] = [a for a in arms["rule"] if severe(nvd.get(a["cve"], {}))]
    for arm, rows in arms.items():
        kev_hits = sum(a["hit_kev"] for a in rows)
        hits = sum(a["hit"] == "yes" for a in rows)
        matured = [a for a in rows if a["hit"] != "pending"]
        prec = f"{sum(a['hit'] == 'yes' for a in matured) / len(matured):.1%}" if matured else "n/a"
        e = EXPECTED[arm]
        lines.append(f"| {arm} | {len(rows)} | {len(rows) / days * 30.44:.1f} | {kev_hits} | {hits} | "
                     f"{len(matured)} | {prec} | {e[0]}, {e[1]:.1%} |")
    lines += ["", ("Hits so far is a floor until each alert's 180 days pass. The CVSS 7+ row was added after "
                   "the backtest and uses NVD's current scores, so it is a follow-up test, not the pre-registered one."),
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
    epss_cross, switches, epss_day, epss_model = refresh_epss(today)
    nuc = nuclei()

    alerts = read_csv(OUT / "alerts.csv")
    known = {(a["cve"], a["arm"]) for a in alerts}
    added = 0
    for cve, arm, trigger, day, published in new_alerts(nvd, kev, sighted, owners, nuc, epss_cross, switches):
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
