"""Build per-CVE sighting timelines from CIRCL vulnerability-lookup.

Inputs (data/sources/circl_raw/): sightings.ndjson (bulk dump from https://vulnerability.circl.lu/dumps/)
and topup_*.json (API pages for sightings newer than the dump). Run with --fetch to refresh the top-up.
Output: data/sources/circl_sightings.csv, one row per cve x type x source_family.
"""
import csv
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

RAW = Path(__file__).parent / "data" / "sources" / "circl_raw"
OUT = Path(__file__).parent / "data" / "sources" / "circl_sightings.csv"
API = "https://vulnerability.circl.lu/api/sighting/?date_from={}&per_page=200&page={}"
# Full records carry a large `content` field that truncates big pages; request only the fields used.
FIELDS = "metadata,data{uuid,vulnerability,type,source,creation_timestamp}"
TOPUP_FROM = "2026-10-04"

FEDIVERSE = {"infosec.exchange", "mastodon.social", "infosec.place", "social.circl.lu", "feedsin.space",
             "poliverso.org", "ioc.exchange", "mastodon.online", "hachyderm.io", "fosstodon.org", "chaos.social"}
GOV_CERT = re.compile(r"(cisa\.gov|hkcert|acn\.gov\.it|cert\.ssi\.gouv\.fr|ncsc|govcert|incibe|cyber\.gc\.ca|"
                      r"kyberturvallisuuskeskus|jvn\.jp|cert\.pl|ccb\.belgium|cert\.|csirt)")


def family(source):
    if not source:
        return "unspecified"
    if source.startswith("The Shadowserver (honeypot/exploited"):
        return "shadowserver_honeypot"
    if source.startswith("The Shadowserver"):
        return "shadowserver_other"
    if source.startswith("MISP/"):
        return "misp"
    if source.startswith("Telegram/"):
        return "telegram"
    host = re.sub(r"^https?://([^/]+).*", r"\1", source).lower()
    if host == "t.me":
        return "telegram"
    if host == "bsky.app":
        return "bluesky"
    if host in FEDIVERSE or "mastodon" in host:
        return "mastodon"
    if host in ("github.com", "gist.github.com"):
        return "github"
    if host == "www.exploit-db.com":
        return "exploitdb"
    if host in ("www.thezdi.com", "www.zerodayinitiative.com"):
        return "zdi"
    if host == "vulnerability.circl.lu":
        return "circl"
    if GOV_CERT.search(host):
        return "gov_cert"
    return "other"


def fetch_topup():
    for f in RAW.glob("topup_*.json"):
        f.unlink()
    page = 1
    while True:
        for attempt in range(5):
            try:
                req = urllib.request.Request(API.format(TOPUP_FROM, page), headers={"X-Fields": FIELDS})
                with urllib.request.urlopen(req, timeout=120) as resp:
                    body = resp.read()
                data = json.loads(body)
                break
            except Exception as e:
                print(f"page {page}: retry after {e}")
                time.sleep(5 * (attempt + 1))
        else:
            raise RuntimeError(f"top-up page {page} failed")
        (RAW / f"topup_{page:04d}.json").write_bytes(body)
        if page * 200 >= data["metadata"]["count"] or not data["data"]:
            return page
        page += 1
        time.sleep(0.5)


def sightings():
    with open(RAW / "sightings.ndjson", encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)
    for f in sorted(RAW.glob("topup_*.json")):
        yield from json.loads(f.read_text(encoding="utf-8"))["data"]


def build():
    agg, seen_uuid = {}, set()
    for r in sightings():
        if r["uuid"] in seen_uuid:
            continue
        seen_uuid.add(r["uuid"])
        vuln = (r.get("vulnerability") or "").upper()
        if not vuln.startswith("CVE-"):
            continue
        ts = r["creation_timestamp"]
        key = (vuln, r["type"], family(r.get("source")))
        a = agg.setdefault(key, [ts, ts, set()])
        a[0], a[1] = min(a[0], ts), max(a[1], ts)
        a[2].add(ts[:10])
    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "type", "source_family", "first_ts", "last_ts", "n_days"])
        for (cve, typ, fam), (first, last, days) in sorted(agg.items()):
            w.writerow([cve, typ, fam, first, last, len(days)])
    return len(seen_uuid), len(agg)


if __name__ == "__main__":
    assert family("The Shadowserver (honeypot/exploited-vulnerabilities) - (2026-10-14)") == "shadowserver_honeypot"
    assert family("https://bsky.app/profile/x/post/1") == "bluesky"
    assert family("https://infosec.exchange/@a/1") == "mastodon"
    assert family(None) == "unspecified"
    if "--fetch" in sys.argv:
        print("top-up pages:", fetch_topup())
    print("sightings, rows:", build())
