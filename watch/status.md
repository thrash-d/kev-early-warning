# Live watch status

Last run 2026-11-17. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-17 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 159 | 146.7 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 117 | 107.9 | 7 | 7 | 7 | 100.0% [64.6%-100.0%] | 36.0, 11.2% |
| epss | 1 | 0.9 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 13 | 12.0 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 28 | 25.8 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.02 | 61 | 56.3 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 123 | 113.5 | 4 | 4 | 4 | 100.0% [51.0%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-63219 | poc_or_hn | poc_2nd_owner | 2026-11-17 | 2026-09-03 |  |  |
| CVE-2026-78287 | poc_or_hn | poc_2nd_owner | 2026-11-17 | 2026-11-11 |  |  |
| CVE-2026-88812 | poc_or_hn | hn | 2026-11-17 | 2026-10-27 |  |  |
| CVE-2026-93515 | poc_or_hn | hn | 2026-11-17 | 2026-10-28 |  |  |
| CVE-2026-93536 | poc_or_hn | hn | 2026-11-17 | 2026-10-28 |  |  |
| CVE-2026-93541 | poc_or_hn | hn | 2026-11-17 | 2026-09-24 |  |  |
| CVE-2026-94281 | poc_or_hn | hn | 2026-11-17 | 2026-09-24 |  |  |
| CVE-2026-94283 | poc_or_hn | hn | 2026-11-17 | 2026-09-28 |  |  |
| CVE-2026-94286 | poc_or_hn | hn | 2026-11-17 | 2026-09-28 |  |  |
| CVE-2026-94287 | poc_or_hn | hn | 2026-11-17 | 2026-09-28 |  |  |
| CVE-2026-102657 | rule | nuclei | 2026-11-17 | 2026-11-06 |  |  |
| CVE-2026-104476 | rule | nuclei | 2026-11-17 | 2026-10-03 |  |  |
| CVE-2026-109991 | rule | nuclei | 2026-11-17 | 2026-11-07 |  |  |
| CVE-2026-111057 | rule | nuclei | 2026-11-17 | 2026-10-19 |  |  |
| CVE-2026-120409 | rule | nuclei | 2026-11-17 | 2026-11-09 |  |  |
| CVE-2026-123807 | rule | nuclei | 2026-11-17 | 2026-11-09 |  |  |
| CVE-2026-19715 | rule | nuclei | 2026-11-17 | 2026-08-27 |  |  |
| CVE-2026-39732 | rule | nuclei | 2026-11-17 | 2026-10-30 |  |  |
| CVE-2026-62032 | rule | nuclei | 2026-11-17 | 2026-10-10 |  |  |
| CVE-2026-63219 | rule | poc_2nd_owner | 2026-11-17 | 2026-09-03 |  |  |
| CVE-2026-75918 | rule | nuclei | 2026-11-17 | 2026-08-19 |  |  |
| CVE-2026-78287 | rule | poc_2nd_owner | 2026-11-17 | 2026-11-11 |  |  |
| CVE-2026-81197 | rule | nuclei | 2026-11-17 | 2026-09-02 |  |  |
| CVE-2026-86538 | rule | nuclei | 2026-11-17 | 2026-09-07 |  |  |
| CVE-2026-87916 | rule | nuclei | 2026-11-17 | 2026-09-12 |  |  |
| CVE-2026-90436 | rule | poc_2nd_owner | 2026-11-17 | 2026-11-06 |  |  |
| CVE-2026-99288 | rule | poc_2nd_owner | 2026-11-17 | 2026-11-10 |  |  |
| CVE-2026-112706 | poc_or_hn | poc_2nd_owner | 2026-11-16 | 2026-10-26 |  |  |
| CVE-2026-124020 | poc_or_hn | poc_2nd_owner | 2026-11-16 | 2026-11-13 |  |  |
| CVE-2026-15315 | poc_or_hn | poc_2nd_owner | 2026-11-16 | 2026-08-18 |  |  |
| CVE-2026-90436 | poc_or_hn | hn | 2026-11-16 | 2026-11-06 |  |  |
| CVE-2026-112706 | rule | poc_2nd_owner | 2026-11-16 | 2026-10-26 |  |  |
| CVE-2026-119485 | rule | nuclei | 2026-11-16 | 2026-11-03 |  |  |
| CVE-2026-124020 | rule | poc_2nd_owner | 2026-11-16 | 2026-11-13 |  |  |
| CVE-2026-15315 | rule | poc_2nd_owner | 2026-11-16 | 2026-08-18 |  |  |
| CVE-2026-63645 | rule | nuclei | 2026-11-16 | 2026-09-24 |  |  |
| CVE-2026-99288 | poc_or_hn | hn | 2026-11-15 | 2026-11-10 |  |  |
| CVE-2026-81648 | epss_0.02 | epss_0.02 | 2026-11-14 | 2026-09-13 |  |  |
| CVE-2026-68982 | poc_or_hn | poc_2nd_owner | 2026-11-14 | 2026-11-09 |  |  |
| CVE-2026-76954 | poc_or_hn | poc_2nd_owner | 2026-11-14 | 2026-11-12 |  |  |
