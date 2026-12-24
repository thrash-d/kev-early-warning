# kev-early-warning

Which free public signals warn that a CVE will be exploited, and how early?
This study compares the EPSS score, CISA's KEV catalog and SSVC labels,
vendor exploited flags, public exploit code and Hacker News mentions. It
measures each one against two outcomes: KEV listing, and the first attack
that Shadowserver honeypots saw.

## The rule

Alert on a CVE at most 90 days old the first time a second GitHub owner posts
a proof-of-concept repo for it or a nuclei template lands for it.

## The live test

The rule is running forward on new CVEs, with its arms and pass condition
written down before the first run. Commit
`a00cd32c6fb5c6af97061e8b9855e6f6519298c6` recorded the rule at 00:32 CDT on
2026-10-16, and the first run came about a minute later. An amendment the
same day, while every alert was still pending, added a second arm that swaps
nuclei for Hacker News, plus lower EPSS thresholds to compare against. Both are in `FINDINGS.md`
under "Live watch".

- Alerts count for signals dated 2026-10-16 to 2027-01-13, a 90-day window.
- Each alert gets 180 days to reach KEV or a honeypot sighting. Final scoring
  is on 2027-07-12.
- The alert ledger is `watch/alerts.csv`, and the running tally is
  `watch/status.md`. A scheduled job in a private repo runs `early_watch.py`
  once a day and commits both.

## Backtest results

The backtest uses data from 2021 to 2026. Each number below comes from `FINDINGS.md`,
with the script that produces it.

- At an equal alert budget, the 2nd-owner PoC or Hacker News rule caught 22.2%
  of fresh KEV CVEs before listing, at 11.70% precision and 26.7 alerts a
  month. EPSS at 0.10 caught 7.9% at 4.97% precision and 28.4 alerts a month.
  `export_viz.py`
- The 2nd-owner PoC rule alone ran 12.04% to 17.93% precision at 17.1 to 13.4
  alerts a month, for follow-ups of 90 to 365 days. `rigor.py`
- When Microsoft marks a bug as exploited, KEV lists it within one day 89.5%
  of the time. `shootout.py`
- Shadowserver honeypots recorded exploitation of 982 CVEs, and 689 of them
  are not in KEV. `honeypot.py`
- Grading EPSS against KEV with today's scores, instead of the scores from the
  day before listing, overstates what a defender saw in time by 2.3x to 2.9x.
  `inflation.py`

A fresh CVE is one published at most 90 days before its KEV listing.

## Alert volume

The live run fires far more alerts than the backtest did. From the status
file dated 2026-12-13:

| Arm | Backtest alerts a month | Live alerts a month |
|---|---|---|
| Rule: 2nd-owner PoC or nuclei | 40.9 | 212.6 |
| 2nd-owner PoC or Hacker News | 36.1 | 163.0 |
| EPSS at 0.10 | 32.1 | 9.3 |

The backtest figures come from `honeypot.py`. `FINDINGS.md` traces the gap
to the 2026 CVE surge and to EPSS v5 scoring fresh CVEs lower.

## Limits

Honeypot sightings are gated by Shadowserver's detection rules, so the first
sighting can trail the first real attack by weeks. KEV misses many exploited
CVEs, so some alerts counted as misses were real, and the true precision is
likely higher than reported. The other limits are under "Limits to state in
any write-up" in `HANDOFF.md`.

## Rebuild

Needs Python 3.13, bash (Git Bash on Windows), git, curl and about 15 GB free.

```bash
python -m venv .venv && .venv/Scripts/python -m pip install -r requirements.txt && bash fetch_data.sh
```

Then run the scripts from the repo root in the order listed in `HANDOFF.md`.
`ingest.py` and `robustness.py` take about 8 minutes each.

## Credits

- EPSS scores from FIRST, at [first.org/epss](https://www.first.org/epss/).
  Jacobs et al., "Exploit Prediction Scoring System (EPSS)", 2021.
- CISA's Known Exploited Vulnerabilities catalog.
- PoC-in-GitHub by nomi-sec.
- ProjectDiscovery's nuclei-templates.
- Shadowserver honeypot sightings, through CIRCL's vulnerability-lookup.
- Hacker News, through the Algolia search API.
- The GPM paper, arXiv 2609.31004, the closest prior work on PoC owners.

`PLAN.md` maps the rest of the prior work and what this study adds to it.

## License

The code is under the MIT License, in `LICENSE`. `FINDINGS.md` and this
README are under Creative Commons Attribution 4.0, in `LICENSE-CC-BY-4.0`.
Data from the sources under "Credits", including the copies in `watch/state/`
and `data/sources/`, keeps its own terms.
