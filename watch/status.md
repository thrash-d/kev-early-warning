# Live watch status

Last run 2026-10-18. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-10-18 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 6 | n/a | 0 | 0 | 0 | n/a | 40.8, 16.8% |
| poc_or_hn | 6 | n/a | 0 | 0 | 0 | n/a | 36.0, 11.2% |
| epss | 0 | n/a | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 0 | n/a | 0 | 0 | 0 | n/a | n/a |
| epss_0.03 | 0 | n/a | 0 | 0 | 0 | n/a | n/a |
| epss_0.02 | 2 | n/a | 0 | 0 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 4 | n/a | 0 | 0 | 0 | n/a | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-15981 | epss_0.02 | epss_0.02 | 2026-10-18 | 2026-07-23 |  |  |
| CVE-2026-111391 | poc_or_hn | hn | 2026-10-18 | 2026-10-16 |  |  |
| CVE-2026-55562 | poc_or_hn | hn | 2026-10-18 | 2026-10-13 |  |  |
| CVE-2026-61732 | poc_or_hn | poc_2nd_owner | 2026-10-18 | 2026-09-24 |  |  |
| CVE-2026-61732 | rule | poc_2nd_owner | 2026-10-18 | 2026-09-24 |  |  |
| CVE-2026-96186 | epss_0.02 | epss_0.02 | 2026-10-17 | 2026-10-13 |  |  |
| CVE-2026-49950 | poc_or_hn | hn | 2026-10-17 | 2026-10-13 |  |  |
| CVE-2026-96652 | poc_or_hn | poc_2nd_owner | 2026-10-17 | 2026-09-23 |  |  |
| CVE-2026-96652 | rule | poc_2nd_owner | 2026-10-17 | 2026-09-23 |  |  |
| CVE-2026-96889 | rule | poc_2nd_owner | 2026-10-17 | 2026-09-23 |  |  |
| CVE-2026-99999 | rule | poc_2nd_owner | 2026-10-17 | 2026-10-15 |  |  |
| CVE-2026-96889 | poc_or_hn | hn | 2026-10-16 | 2026-09-23 |  |  |
| CVE-2026-108578 | rule | nuclei | 2026-10-16 | 2026-10-11 |  |  |
| CVE-2026-76268 | rule | nuclei | 2026-10-16 | 2026-10-07 |  |  |
