# kev-early-warning

Research on which free public signals warn that a CVE will be exploited, and
how early. It compares EPSS, CISA's KEV catalog and SSVC labels, vendor
exploited flags, public exploit code and Hacker News mentions against two
outcomes: KEV listing and Shadowserver honeypot sightings.

Results are in `FINDINGS.md`. `HANDOFF.md` has the summary, rebuild order and
open problems. `PLAN.md` has the research questions and prior work.

## Rebuild

Needs Python 3.13, bash (Git Bash on Windows), git, curl and about 15 GB free.

    python -m venv .venv
    .venv/Scripts/python -m pip install -r requirements.txt
    bash fetch_data.sh

Then run the scripts from the repo root in the order listed in `HANDOFF.md`.
`ingest.py` and `robustness.py` take about 8 minutes each.

## Limits

Honeypot sightings are gated by Shadowserver's detection rules, so the first
sighting can trail the first real attack by weeks. KEV misses many exploited
CVEs, so some alerts counted as misses were real, and the true precision is
likely higher than reported. The other limits are under "Limits to state in
any write-up" in `HANDOFF.md`.
