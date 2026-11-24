# Live watch status

Last run 2026-11-24. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-23 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 269 | 204.7 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 208 | 158.3 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 13 | 9.9 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 24 | 18.3 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 54 | 41.1 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 95 | 72.3 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 213 | 162.1 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-128138 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-19 |  |  |
| CVE-2026-129987 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-18 |  |  |
| CVE-2026-131914 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-19 |  |  |
| CVE-2026-128138 | rule | poc_2nd_owner | 2026-11-24 | 2026-11-19 |  |  |
| CVE-2026-129987 | rule | poc_2nd_owner | 2026-11-24 | 2026-11-18 |  |  |
| CVE-2026-131914 | rule | poc_2nd_owner | 2026-11-24 | 2026-11-19 |  |  |
| CVE-2026-100397 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-17 |  |  |
| CVE-2026-106426 | poc_or_hn | hn | 2026-11-23 | 2026-10-06 |  |  |
| CVE-2026-110960 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-15 |  |  |
| CVE-2026-111760 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-16 |  |  |
| CVE-2026-113408 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-12 |  |  |
| CVE-2026-114202 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-116442 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-116448 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-116561 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-19 |  |  |
| CVE-2026-118028 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-19 |  |  |
| CVE-2026-118899 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-119077 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-13 |  |  |
| CVE-2026-119179 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-03 |  |  |
| CVE-2026-119258 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-14 |  |  |
| CVE-2026-120539 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-21 |  |  |
| CVE-2026-120681 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-20 |  |  |
| CVE-2026-120967 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-120993 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-121385 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-20 |  |  |
| CVE-2026-123640 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-125283 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-126967 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-126978 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-128134 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-13 |  |  |
| CVE-2026-129039 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-20 |  |  |
| CVE-2026-129043 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-20 |  |  |
| CVE-2026-129056 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-20 |  |  |
| CVE-2026-129073 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-20 |  |  |
| CVE-2026-129175 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-20 |  |  |
| CVE-2026-129474 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-19 |  |  |
| CVE-2026-130648 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-18 |  |  |
| CVE-2026-132779 | poc_or_hn | hn | 2026-11-23 | 2026-11-23 |  |  |
| CVE-2026-133113 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-19 |  |  |
| CVE-2026-133114 | poc_or_hn | poc_2nd_owner | 2026-11-23 | 2026-11-19 |  |  |
