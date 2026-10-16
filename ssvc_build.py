"""Build first-seen timestamps of CISA-ADP SSVC labels per CVE from cisagov/vulnrichment history."""
import csv
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).parent / "data" / "sources" / "vulnrichment"
OUT = Path(__file__).parent / "data" / "sources" / "ssvc_history.csv"
CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,})\.json$")

log = subprocess.run(["git", "-C", str(REPO), "log", "--reverse", "--first-parent", "--no-renames", "--raw",
                      "--no-abbrev", "--format=@%cI", "HEAD"], capture_output=True, check=True).stdout.decode()
versions, ts, commits = [], None, 0
for line in log.splitlines():
    if line.startswith("@"):
        ts, commits = line[1:], commits + 1
    elif line.startswith(":"):
        meta, path = line.split("\t", 1)
        parts = meta.split()
        m = CVE_RE.search(path)
        if m and parts[4] != "D":
            versions.append((ts, m.group(1), parts[3]))
print(f"commits {commits}, CVE file versions {len(versions)}", file=sys.stderr)

unique = list(dict.fromkeys(sha for _, _, sha in versions))
with tempfile.TemporaryFile() as shas:
    shas.write("\n".join(unique).encode() + b"\n")
    shas.seek(0)
    proc = subprocess.Popen(["git", "-C", str(REPO), "cat-file", "--batch"], stdin=shas, stdout=subprocess.PIPE)
    labels, bad = {}, 0
    for sha in unique:
        header = proc.stdout.readline().split()
        body = proc.stdout.read(int(header[2]))
        proc.stdout.read(1)
        try:
            doc = json.loads(body)
        except ValueError:
            bad += 1
            continue
        opts = {}
        for adp in doc.get("containers", {}).get("adp", []):
            if adp.get("providerMetadata", {}).get("shortName") != "CISA-ADP":
                continue
            for metric in adp.get("metrics", []):
                other = metric.get("other", {})
                if other.get("type") == "ssvc":
                    for o in other.get("content", {}).get("options", []):
                        opts.update(o)
        labels[sha] = opts
    proc.wait()
print(f"unique blobs {len(unique)}, unparseable {bad}", file=sys.stderr)

rows = {}
for ts, cve, sha in versions:
    r = rows.setdefault(cve, {"first_seen_ts": ts})
    opts = labels.get(sha) or {}
    exp = opts.get("Exploitation")
    if exp in ("none", "poc", "active") and f"first_{exp}_ts" not in r:
        r[f"first_{exp}_ts"] = ts
    if opts:
        r["current_exploitation"] = exp or ""
        r["automatable"] = opts.get("Automatable", "")
        r["technical_impact"] = opts.get("Technical Impact", "")

cols = ["cve", "first_seen_ts", "first_none_ts", "first_poc_ts", "first_active_ts",
        "current_exploitation", "automatable", "technical_impact"]
with open(OUT, "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=cols)
    w.writeheader()
    for cve, r in sorted(rows.items()):
        w.writerow({"cve": cve, **{c: r.get(c, "") for c in cols[1:]}})
print(f"CVEs written {len(rows)}", file=sys.stderr)
