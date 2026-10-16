"""Build stopransomware.csv from CISA #StopRansomware advisory pages."""
import csv
import html
import re
import subprocess
import time
import urllib.request
from datetime import datetime
from pathlib import Path

TMP = Path(__file__).parent
ADV = TMP / "adv"
OUT = TMP / "data" / "sources" / "stopransomware.csv"
CVE_RE = re.compile(r"CVE[-\s](\d{4})-(\d{4,})", re.I)
REV_RE = re.compile(r"((?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4})\s*:\s*(?:Initial|Updated|Update|Added|Revised|Modified)", re.I)

REV_LABEL_FIRST_RE = re.compile(r"(?:Initial|Updated|Revised) (?:Version|Publication|Release)\s*:\s*((?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4})", re.I)
GROUP_OVERRIDES = {"AA23-040A": "DPRK state-sponsored (Maui, H0lyGh0st)"}

ADV.mkdir(exist_ok=True)
ids = sorted(set((TMP / "ids.txt").read_text().split()))
rows, skipped, failed, pdf_count = [], [], [], {}
for aid in ids:
    f = ADV / f"{aid}.html"
    if not f.exists():
        try:
            req = urllib.request.Request(f"https://www.cisa.gov/news-events/cybersecurity-advisories/{aid}",
                                         headers={"User-Agent": "Mozilla/5.0"})
            f.write_bytes(urllib.request.urlopen(req, timeout=30).read())
            time.sleep(1)
        except Exception as e:
            failed.append(f"{aid} ({e})")
            continue
    page = f.read_text(encoding="utf-8")
    title = html.unescape(re.search(r"<title>([^<|]*)", page).group(1)).strip()
    if "stopransomware" not in title.lower().replace(" ", ""):
        skipped.append(aid)
        continue
    text = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))
    # Cut the related-links footer; the feedback banner can sit at the top, so it is not a safe cut point.
    body = text[:text.rfind("Related Advisories")] if "Related Advisories" in text else text
    revs = sorted(datetime.strptime(d, "%B %d, %Y").date().isoformat()
                  for d in REV_RE.findall(body) + REV_LABEL_FIRST_RE.findall(body))
    release = re.search(r'Release Date.*?datetime="(\d{4}-\d{2}-\d{2})', page, re.S)
    orig = re.search(r"(?i)originally (?:published|released),? ((?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4})", body)
    published = (release.group(1) if release
                 else datetime.strptime(orig.group(1).title(), "%B %d, %Y").date().isoformat() if orig
                 else revs[0] if revs else "")
    # Older page layout: "Last Revised <date>" instead of a Release Date field.
    last = re.search(r"Last Revised ((?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4})", text)
    updated = datetime.strptime(last.group(1), "%B %d, %Y").date().isoformat() if last else (revs[-1] if revs else "")
    if updated == published:
        updated = ""
    group = re.sub(r"(?i)^#?\s*stop\s*ransomware\s*:?\s*", "", title)
    group = GROUP_OVERRIDES.get(aid.upper()) or re.split(r"(?i)\s+ransomware\b|:|\s+-\s+", group)[0].strip()
    cves = {f"CVE-{y}-{n}" for y, n in CVE_RE.findall(body)}
    # Page HTML can omit technical sections; the newest PDF has the full advisory text.
    pdfs = sorted(set(re.findall(rf'href="((?:https://www\.cisa\.gov)?/sites/default/files/[^"]*{aid}[^"]*\.pdf)"', page, re.I)),
                  key=lambda u: re.sub(r"^https://www\.cisa\.gov", "", u))
    if pdfs:
        pdf = ADV / f"{aid}.pdf"
        if not pdf.exists():
            try:
                url = pdfs[-1] if pdfs[-1].startswith("http") else "https://www.cisa.gov" + pdfs[-1]
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                pdf.write_bytes(urllib.request.urlopen(req, timeout=60).read())
                time.sleep(1)
            except Exception as e:
                failed.append(f"{aid} pdf ({e})")
        if pdf.exists():
            pdf_text = subprocess.run(["pdftotext", str(pdf), "-"], capture_output=True, text=True,
                                      encoding="utf-8", errors="replace").stdout
            cves |= {f"CVE-{y}-{n}" for y, n in CVE_RE.findall(pdf_text)}
            pdf_count[aid] = len(cves)
    cves = sorted(cves)
    for cve in cves:
        rows.append([cve, aid.upper(), title, group, published, updated])
    if not cves:
        rows.append(["", aid.upper(), title, group, published, updated])

with open(OUT, "w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["cve", "advisory_id", "advisory_title", "group", "published", "updated"])
    w.writerows(rows)

with_cve = [r for r in rows if r[0]]
print("advisories kept:", len({r[1] for r in rows}), "| with CVEs:", len({r[1] for r in with_cve}))
print("distinct CVEs:", len({r[0] for r in with_cve}), "| rows:", len(with_cve))
print("published range:", min(r[4] for r in rows), "to", max(r[4] for r in rows))
print("skipped (not #StopRansomware titled):", skipped)
print("failed:", failed)
for r in with_cve[:3]:
    print(r)
