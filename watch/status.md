# Live watch status

Last run 2026-11-18. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-18 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 170 | 152.2 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 125 | 111.9 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 2 | 1.8 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 13 | 11.6 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 29 | 26.0 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 67 | 60.0 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 131 | 117.3 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-111218 | epss | epss_0.10 | 2026-11-18 | 2026-10-15 |  |  |
| CVE-2026-102657 | epss_0.02 | epss_0.02 | 2026-11-18 | 2026-11-06 |  |  |
| CVE-2026-111057 | epss_0.02 | epss_0.02 | 2026-11-18 | 2026-10-19 |  |  |
| CVE-2026-111227 | epss_0.02 | epss_0.02 | 2026-11-18 | 2026-10-15 |  |  |
| CVE-2026-111228 | epss_0.02 | epss_0.02 | 2026-11-18 | 2026-10-15 |  |  |
| CVE-2026-126723 | epss_0.02 | epss_0.02 | 2026-11-18 | 2026-11-11 |  |  |
| CVE-2026-86538 | epss_0.02 | epss_0.02 | 2026-11-18 | 2026-09-07 |  |  |
| CVE-2026-126723 | epss_0.03 | epss_0.03 | 2026-11-18 | 2026-11-11 |  |  |
| CVE-2026-113425 | poc_or_hn | hn | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-114952 | poc_or_hn | hn | 2026-11-18 | 2026-11-17 |  |  |
| CVE-2026-121810 | poc_or_hn | hn | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-123007 | poc_or_hn | poc_2nd_owner | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-123633 | poc_or_hn | poc_2nd_owner | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-123634 | poc_or_hn | hn | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-99312 | poc_or_hn | hn | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-116692 | rule | nuclei | 2026-11-18 | 2026-10-27 |  |  |
| CVE-2026-121853 | rule | nuclei | 2026-11-18 | 2026-11-13 |  |  |
| CVE-2026-123007 | rule | poc_2nd_owner | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-123633 | rule | poc_2nd_owner | 2026-11-18 | 2026-11-18 |  |  |
| CVE-2026-123655 | rule | nuclei | 2026-11-18 | 2026-11-06 |  |  |
| CVE-2026-123751 | rule | nuclei | 2026-11-18 | 2026-11-09 |  |  |
| CVE-2026-124450 | rule | nuclei | 2026-11-18 | 2026-11-08 |  |  |
| CVE-2026-129131 | rule | nuclei | 2026-11-18 | 2026-11-13 |  |  |
| CVE-2026-63445 | rule | nuclei | 2026-11-18 | 2026-09-18 |  |  |
| CVE-2026-88995 | rule | nuclei | 2026-11-18 | 2026-09-13 |  |  |
| CVE-2026-114938 | poc_or_hn | poc_2nd_owner | 2026-11-17 | 2026-11-17 |  |  |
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
