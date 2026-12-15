"""Search for a sharper alert rule than the live watch's, on 2026 data only.

Inputs, all from the repo or free downloads:
  watch/state/*.csv          live-watch state (NVD, PoC repos, honeypot, Hacker News)
  data/watch/kev.json        CISA KEV catalog
  data/watch/nvd_snap/       one watch/state/nvd.csv per day, from git history
  data/watch/nuc_adds.txt    nuclei-templates first-parent adds (git log, as in signals.py)
  data/watch/nuc_vendor.json vendor field of each 2026 template at its add commit
  data/watch/cna.json        affected vendors from the CNA's cvelistV5 record
  data/watch/cna2.json       vendors, products, CVSS vector and title from the same record

Dev window: signals 2026-07-08 to 2026-10-15. Holdout: the live window,
2026-10-16 to 2026-12-14. Outcome: KEV or honeypot within 60 days, capped at
the run date, so both windows are scored on the same follow-up.
"""
import csv
import glob
import json
import os
import re
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone

S, W = "watch/state/", "data/watch/"
TODAY, FU = date(2026, 12, 15), 60
D = date.fromisoformat
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())

nvd = {r["cve"]: r for r in csv.DictReader(open(S + "nvd.csv", encoding="utf-8"))}
pub = {c: D(r["published"]) for c, r in nvd.items()}
kev_rows = json.load(open(W + "kev.json", encoding="utf-8"))["vulnerabilities"]
kev = {v["cveID"]: D(v["dateAdded"]) for v in kev_rows}
kev_vendor = defaultdict(list)
for v in kev_rows:
    kev_vendor[norm(v["vendorProject"])].append(D(v["dateAdded"]))
hp = {r["cve"]: D(r["first_day"]) for r in csv.DictReader(open(S + "honeypot.csv"))}

nuc, ts = {}, None
for line in open(W + "nuc_adds.txt", encoding="utf-8"):
    line = line.strip()
    if line.startswith("@"):
        ts = datetime.fromisoformat(line[1:]).astimezone(timezone.utc).date()
    elif line and (m := CVE.search(line.rsplit("/", 1)[-1])):
        c = m.group(0).upper()
        nuc[c] = min(nuc.get(c, ts), ts)
nuc_vendor = json.load(open(W + "nuc_vendor.json"))
cna = json.load(open(W + "cna.json"))
cna2 = json.load(open(W + "cna2.json"))
# First day EPSS reached each threshold; "x" means before the watch's EPSS history starts.
epss = {r["cve"]: r for r in csv.DictReader(open(S + "epss_cross.csv"))}
EDGE = re.compile(r"vpn|firewall|gateway|secure access|remote access|ssl|file transfer|\bmft\b|moveit|goanywhere"
                  r"|router|load balanc|big-ip|fortigate|fortios|fortiweb|fortiproxy|pan-os|globalprotect|netscaler"
                  r"|citrix adc|connect secure|policy secure|sonicwall|\bsma\b|\basa\b|firepower|appliance"
                  r"|exchange|sharepoint|web server|reverse proxy|waf\b", re.I)

owners = defaultdict(dict)
for r in csv.DictReader(open(S + "poc_seen.csv", encoding="utf-8")):
    c = r["cve"].upper()
    if c in pub and r["fork"] == "False":
        d = D(r["created"][:10])
        if d >= pub[c] and d < owners[c].get(r["owner"], date.max):
            owners[c][r["owner"]] = d


def nth_owner(c, n):
    days = sorted(owners[c].values())
    return days[n - 1] if len(days) >= n else None


snaps = sorted(glob.glob(W + "nvd_snap/*.csv"))
snap_days = [D(os.path.basename(p)[:10]) for p in snaps]
snap_cache = {}


def nvd_on(day):
    """NVD row set from the last daily snapshot taken by the run that saw the alert."""
    i = max((j for j, s in enumerate(snap_days) if s <= day + timedelta(days=1)), default=None)
    if i is None:
        return None
    if i not in snap_cache:
        snap_cache[i] = {r["cve"]: r for r in csv.DictReader(open(snaps[i], encoding="utf-8"))}
    return snap_cache[i]


def prior_kev(vendor, day):
    return sum(1 for d in kev_vendor.get(norm(vendor), []) if d < day) if vendor else 0


def candidates():
    for c, p in pub.items():
        sig = {"o2": nth_owner(c, 2), "o3": nth_owner(c, 3), "nuc": nuc.get(c)}
        if sig["o2"] or sig["nuc"]:
            yield dict(cve=c, pub=p, **sig)


def first(a, keys):
    days = [a[k] for k in keys if a[k]]
    day = min(days) if days else None
    return day if day and (day - a["pub"]).days <= 90 else None


def rule_base(a):
    return first(a, ("o2", "nuc"))


def cpe_filter(point_in_time):
    def rule(a):
        day = first(a, ("o2", "nuc"))
        if not day:
            return None
        row = (nvd_on(day) or {}).get(a["cve"]) if point_in_time else nvd[a["cve"]]
        return day if row and row["cpe_vendor"] else None
    return rule


def template_vendor(n):
    def rule(a):
        day = first(a, ("o2", "nuc"))
        return day if day and prior_kev(nuc_vendor.get(a["cve"], [""])[0], day) >= n else None
    return rule


def cna_vendor(n):
    def rule(a):
        day = first(a, ("o2", "nuc"))
        vendors = (cna.get(a["cve"]) or [[]])[0] or []
        return day if day and max([prior_kev(v, day) for v in vendors] + [0]) >= n else None
    return rule


def epss_by(a, t, day):
    v = (epss.get(a["cve"]) or {}).get(f"t{t:.2f}", "")
    return bool(v) and (v == "x" or D(v) <= day)


def addon(name, a, day):
    rec = cna2.get(a["cve"]) or {}
    if name.startswith("epss"):
        return epss_by(a, float(name.split()[1]), day)
    if name.startswith("poc within"):
        first_owner = nth_owner(a["cve"], 1)
        return first_owner is not None and first_owner <= min(day, a["pub"] + timedelta(days=int(name.split()[2])))
    if name == "edge product":
        return bool(EDGE.search(" ".join(rec.get("products", []) + [rec.get("title", "")])))
    if name == "network, no auth":
        v = rec.get("vector", "")
        return "AV:N" in v and "PR:N" in v
    raise ValueError(name)


ADDONS = ["epss 0.02", "epss 0.05", "epss 0.10", "poc within 7", "poc within 14", "edge product", "network, no auth"]


def tv_or(x):
    tv = template_vendor(3)
    def rule(a):
        day = first(a, ("o2", "nuc"))
        return day if day and (tv(a) or addon(x, a, day)) else None
    return rule


def cv_and(x):
    cv = cna_vendor(3)
    def rule(a):
        day = cv(a)
        return day if day and addon(x, a, day) else None
    return rule


RULES = {
    "live rule (2nd-owner PoC or nuclei)": rule_base,
    "CPE in NVD today (look-ahead)": cpe_filter(False),
    "CPE in NVD on the alert day": cpe_filter(True),
    "CNA vendor has 3+ earlier KEV entries": cna_vendor(3),
    "template vendor has 3+ earlier KEV entries": template_vendor(3),
    **{f"template vendor OR {x}": tv_or(x) for x in ADDONS},
    **{f"CNA vendor AND {x}": cv_and(x) for x in ADDONS},
}


def score(lo, hi):
    months = ((hi - lo).days + 1) / 30.44
    print(f"\nSignals {lo} to {hi}, outcome within {FU} days")
    for name, rule in RULES.items():
        n = k = 0
        for a in candidates():
            day = rule(a)
            if not day or not lo <= day <= hi:
                continue
            if any(o and o <= day for o in (kev.get(a["cve"]), hp.get(a["cve"]))):
                continue
            end = min(day + timedelta(days=FU), TODAY)
            n += 1
            k += any(o and day < o <= end for o in (kev.get(a["cve"]), hp.get(a["cve"])))
        print(f"  {name}: {n} alerts, {n / months:.1f} a month, {k} hits, {k / n if n else 0:.1%}")


if __name__ == "__main__":
    score(date(2026, 7, 8), date(2026, 10, 15))
    score(date(2026, 10, 17), date(2026, 12, 14))
