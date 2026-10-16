"""Find KEV entries whose knownRansomwareCampaignUse flipped Unknown -> Known, from cisagov/kev-data history.

Output: data/ransomware_flips.json, a list of [cve, date_added, flip_date].
"""
import json
import subprocess
from pathlib import Path

REPO = Path(__file__).parent / "data" / "kev-data"
OUT = Path(__file__).parent / "data" / "ransomware_flips.json"
FILE = "known_exploited_vulnerabilities.json"


def git(*a):
    return subprocess.run(["git", "-C", str(REPO), *a], capture_output=True, check=True).stdout


if __name__ == "__main__":
    commits = git("log", "--reverse", "--first-parent", "--format=%H %cs", "--", FILE).decode().split()
    prev, flips, bad = {}, [], 0
    for sha, day in zip(commits[::2], commits[1::2], strict=True):
        try:
            doc = json.loads(git("show", f"{sha}:{FILE}"))
        except ValueError:
            bad += 1
            continue
        cur = {v["cveID"]: (v["dateAdded"], v.get("knownRansomwareCampaignUse")) for v in doc["vulnerabilities"]}
        flips += [[cve, added, day] for cve, (added, rw) in cur.items()
                  if rw == "Known" and prev.get(cve, (None, None))[1] == "Unknown"]
        prev = cur
    OUT.write_text(json.dumps(flips), encoding="utf-8")
    print(f"snapshots {len(commits) // 2}, unparseable {bad}, flips {len(flips)}")
