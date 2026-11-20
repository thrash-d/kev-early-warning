# Live watch status

Last run 2026-11-20. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-20 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 183 | 154.7 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 137 | 115.8 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 2 | 1.7 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 14 | 11.8 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 32 | 27.1 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 72 | 60.9 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 141 | 119.2 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-124003 | epss_0.02 | epss_0.02 | 2026-11-20 | 2026-11-12 |  |  |
| CVE-2026-18351 | epss_0.02 | epss_0.02 | 2026-11-20 | 2026-09-10 |  |  |
| CVE-2026-58400 | epss_0.02 | epss_0.02 | 2026-11-20 | 2026-09-03 |  |  |
| CVE-2026-18351 | epss_0.03 | epss_0.03 | 2026-11-20 | 2026-09-10 |  |  |
| CVE-2026-58400 | epss_0.03 | epss_0.03 | 2026-11-20 | 2026-09-03 |  |  |
| CVE-2026-124002 | epss_0.05 | epss_0.05 | 2026-11-20 | 2026-11-12 |  |  |
| CVE-2026-117517 | poc_or_hn | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-121481 | poc_or_hn | hn | 2026-11-20 | 2026-11-18 |  |  |
| CVE-2026-126714 | poc_or_hn | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-129496 | poc_or_hn | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-133430 | poc_or_hn | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-117517 | rule | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-119199 | rule | nuclei | 2026-11-20 | 2026-10-29 |  |  |
| CVE-2026-126714 | rule | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-129496 | rule | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-133430 | rule | poc_2nd_owner | 2026-11-20 | 2026-11-19 |  |  |
| CVE-2026-116692 | epss_0.02 | epss_0.02 | 2026-11-19 | 2026-10-27 |  |  |
| CVE-2026-123751 | epss_0.02 | epss_0.02 | 2026-11-19 | 2026-11-09 |  |  |
| CVE-2026-93567 | epss_0.03 | epss_0.03 | 2026-11-19 | 2026-09-18 |  |  |
| CVE-2026-112477 | poc_or_hn | poc_2nd_owner | 2026-11-19 | 2026-10-26 |  |  |
| CVE-2026-128084 | poc_or_hn | hn | 2026-11-19 | 2026-11-13 |  |  |
| CVE-2026-132825 | poc_or_hn | poc_2nd_owner | 2026-11-19 | 2026-11-19 |  |  |
| CVE-2026-95101 | poc_or_hn | hn | 2026-11-19 | 2026-10-14 |  |  |
| CVE-2026-112477 | rule | poc_2nd_owner | 2026-11-19 | 2026-10-26 |  |  |
| CVE-2026-124002 | rule | nuclei | 2026-11-19 | 2026-11-12 |  |  |
| CVE-2026-130352 | rule | nuclei | 2026-11-19 | 2026-11-17 |  |  |
| CVE-2026-132825 | rule | poc_2nd_owner | 2026-11-19 | 2026-11-19 |  |  |
| CVE-2026-58400 | rule | nuclei | 2026-11-19 | 2026-09-03 |  |  |
| CVE-2026-73969 | rule | nuclei | 2026-11-19 | 2026-11-18 |  |  |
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
| CVE-2026-119958 | poc_or_hn | poc_2nd_owner | 2026-11-18 | 2026-11-10 |  |  |
