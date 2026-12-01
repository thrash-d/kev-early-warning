# Live watch status

Last run 2026-12-01. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-30 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 332 | 215.0 | 7 | 7 | 7 | 100.0% [64.6%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 241 | 156.1 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 13 | 8.4 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 25 | 16.2 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 57 | 36.9 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 102 | 66.1 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 253 | 163.9 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-98232 | poc_or_hn | hn | 2026-12-01 | 2026-10-06 |  |  |
| CVE-2026-102359 | rule | nuclei | 2026-11-30 | 2026-11-06 |  |  |
| CVE-2026-107328 | rule | nuclei | 2026-11-30 | 2026-10-29 |  |  |
| CVE-2026-109367 | rule | nuclei | 2026-11-30 | 2026-10-31 |  |  |
| CVE-2026-110706 | rule | nuclei | 2026-11-30 | 2026-11-26 |  |  |
| CVE-2026-116192 | rule | nuclei | 2026-11-30 | 2026-10-25 |  |  |
| CVE-2026-118168 | rule | nuclei | 2026-11-30 | 2026-11-01 |  |  |
| CVE-2026-119757 | rule | nuclei | 2026-11-30 | 2026-11-05 |  |  |
| CVE-2026-125799 | rule | nuclei | 2026-11-30 | 2026-11-15 |  |  |
| CVE-2026-129484 | rule | nuclei | 2026-11-30 | 2026-11-15 |  |  |
| CVE-2026-53998 | rule | nuclei | 2026-11-30 | 2026-11-16 |  |  |
| CVE-2026-133335 | epss_0.02 | epss_0.02 | 2026-11-28 | 2026-11-25 |  |  |
| CVE-2026-135788 | epss_0.02 | epss_0.02 | 2026-11-28 | 2026-11-24 |  |  |
| CVE-2026-123903 | epss_0.03 | epss_0.03 | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-137721 | epss_0.03 | epss_0.03 | 2026-11-28 | 2026-11-27 |  |  |
| CVE-2026-123903 | epss_0.05 | epss_0.05 | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-125812 | poc_or_hn | poc_2nd_owner | 2026-11-28 | 2026-11-25 |  |  |
| CVE-2026-133336 | poc_or_hn | poc_2nd_owner | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-125812 | rule | poc_2nd_owner | 2026-11-28 | 2026-11-25 |  |  |
| CVE-2026-133336 | rule | poc_2nd_owner | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-123903 | epss_0.02 | epss_0.02 | 2026-11-27 | 2026-11-26 |  |  |
| CVE-2026-99233 | poc_or_hn | poc_2nd_owner | 2026-11-27 | 2026-11-02 |  |  |
| CVE-2026-120846 | rule | nuclei | 2026-11-27 | 2026-11-03 |  |  |
| CVE-2026-122060 | rule | nuclei | 2026-11-27 | 2026-11-08 |  |  |
| CVE-2026-123903 | rule | nuclei | 2026-11-27 | 2026-11-26 |  |  |
| CVE-2026-133335 | rule | nuclei | 2026-11-27 | 2026-11-25 |  |  |
| CVE-2026-75597 | rule | nuclei | 2026-11-27 | 2026-10-09 |  |  |
| CVE-2026-99233 | rule | poc_2nd_owner | 2026-11-27 | 2026-11-02 |  |  |
| CVE-2026-99362 | rule | poc_2nd_owner | 2026-11-27 | 2026-11-19 |  |  |
| CVE-2026-103782 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-23 |  |  |
| CVE-2026-129514 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-24 |  |  |
| CVE-2026-135208 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-23 |  |  |
| CVE-2026-63644 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-09 |  |  |
| CVE-2026-129514 | epss_0.03 | epss_0.03 | 2026-11-26 | 2026-11-24 |  |  |
| CVE-2026-128064 | poc_or_hn | poc_2nd_owner | 2026-11-26 | 2026-11-19 |  |  |
| CVE-2026-129991 | poc_or_hn | poc_2nd_owner | 2026-11-26 | 2026-11-18 |  |  |
| CVE-2026-61725 | poc_or_hn | poc_2nd_owner | 2026-11-26 | 2026-10-30 |  |  |
| CVE-2026-98941 | poc_or_hn | hn | 2026-11-26 | 2026-10-23 |  |  |
| CVE-2026-116207 | rule | nuclei | 2026-11-26 | 2026-10-25 |  |  |
| CVE-2026-128064 | rule | poc_2nd_owner | 2026-11-26 | 2026-11-19 |  |  |
