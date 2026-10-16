# Live watch status

Last run 2026-10-16. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-10-16 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 1 | 30.4 | 0 | 0 | 0 | n/a | 40.8, 16.8% |
| epss | 0 | 0.0 | 0 | 0 | 0 | n/a | 36.5, 7.9% |
| rule, CVSS 7+ not XSS | 1 | 30.4 | 0 | 0 | 0 | n/a | 30.1, 20.3% |

Hits so far is a floor until each alert's 180 days pass. The CVSS 7+ row was added after the backtest and uses NVD's current scores, so it is a follow-up test, not the pre-registered one.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-76268 | rule | nuclei | 2026-10-16 | 2026-10-07 |  |  |
