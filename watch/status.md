# Live watch status

Last run 2026-11-15. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-15 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 137 | 134.5 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 102 | 100.2 | 7 | 7 | 7 | 100.0% [64.6%-100.0%] | 36.0, 11.2% |
| epss | 1 | 1.0 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 13 | 12.8 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 28 | 27.5 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.02 | 61 | 59.9 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 108 | 106.0 | 4 | 4 | 4 | 100.0% [51.0%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-81648 | epss_0.02 | epss_0.02 | 2026-11-14 | 2026-09-13 |  |  |
| CVE-2026-68982 | poc_or_hn | poc_2nd_owner | 2026-11-14 | 2026-11-09 |  |  |
| CVE-2026-76954 | poc_or_hn | poc_2nd_owner | 2026-11-14 | 2026-11-12 |  |  |
| CVE-2026-96349 | poc_or_hn | poc_2nd_owner | 2026-11-14 | 2026-09-30 |  |  |
| CVE-2026-68982 | rule | poc_2nd_owner | 2026-11-14 | 2026-11-09 |  |  |
| CVE-2026-76954 | rule | poc_2nd_owner | 2026-11-14 | 2026-11-12 |  |  |
| CVE-2026-96349 | rule | poc_2nd_owner | 2026-11-14 | 2026-09-30 |  |  |
| CVE-2026-115252 | poc_or_hn | poc_2nd_owner | 2026-11-13 | 2026-11-09 |  |  |
| CVE-2026-115252 | rule | poc_2nd_owner | 2026-11-13 | 2026-11-09 |  |  |
| CVE-2026-116000 | rule | nuclei | 2026-11-13 | 2026-10-25 |  |  |
| CVE-2026-119302 | rule | nuclei | 2026-11-13 | 2026-11-11 |  |  |
| CVE-2026-124027 | rule | nuclei | 2026-11-13 | 2026-11-06 |  |  |
| CVE-2026-6460 | rule | poc_2nd_owner | 2026-11-13 | 2026-11-12 |  |  |
| CVE-2026-64858 | rule | nuclei | 2026-11-13 | 2026-11-11 |  |  |
| CVE-2026-81648 | rule | nuclei | 2026-11-13 | 2026-09-13 |  |  |
| CVE-2026-116747 | epss_0.02 | epss_0.02 | 2026-11-12 | 2026-10-26 |  |  |
| CVE-2026-123270 | epss_0.02 | epss_0.02 | 2026-11-12 | 2026-11-09 |  |  |
| CVE-2026-116322 | poc_or_hn | hn | 2026-11-12 | 2026-11-12 |  |  |
| CVE-2026-126170 | poc_or_hn | poc_2nd_owner | 2026-11-12 | 2026-11-11 |  |  |
| CVE-2026-126187 | poc_or_hn | poc_2nd_owner | 2026-11-12 | 2026-11-10 |  |  |
| CVE-2026-47501 | poc_or_hn | hn | 2026-11-12 | 2026-09-30 |  |  |
| CVE-2026-47591 | poc_or_hn | hn | 2026-11-12 | 2026-09-30 |  |  |
| CVE-2026-6460 | poc_or_hn | hn | 2026-11-12 | 2026-11-12 |  |  |
| CVE-2026-119618 | rule | poc_2nd_owner | 2026-11-12 | 2026-11-11 |  |  |
| CVE-2026-125357 | rule | nuclei | 2026-11-12 | 2026-11-10 |  |  |
| CVE-2026-126170 | rule | poc_2nd_owner | 2026-11-12 | 2026-11-11 |  |  |
| CVE-2026-126187 | rule | poc_2nd_owner | 2026-11-12 | 2026-11-10 |  |  |
| CVE-2026-119618 | poc_or_hn | hn | 2026-11-11 | 2026-11-11 |  |  |
| CVE-2026-121529 | poc_or_hn | poc_2nd_owner | 2026-11-11 | 2026-11-10 |  |  |
| CVE-2026-33050 | poc_or_hn | poc_2nd_owner | 2026-11-11 | 2026-11-06 |  |  |
| CVE-2026-92729 | poc_or_hn | hn | 2026-11-11 | 2026-09-16 |  |  |
| CVE-2026-93292 | poc_or_hn | hn | 2026-11-11 | 2026-09-17 |  |  |
| CVE-2026-116747 | rule | nuclei | 2026-11-11 | 2026-10-26 |  |  |
| CVE-2026-121529 | rule | poc_2nd_owner | 2026-11-11 | 2026-11-10 |  |  |
| CVE-2026-123270 | rule | nuclei | 2026-11-11 | 2026-11-09 |  |  |
| CVE-2026-19697 | rule | nuclei | 2026-11-11 | 2026-08-20 |  |  |
| CVE-2026-33050 | rule | poc_2nd_owner | 2026-11-11 | 2026-11-06 |  |  |
| CVE-2026-62850 | rule | nuclei | 2026-11-11 | 2026-11-06 |  |  |
| CVE-2026-92998 | rule | nuclei | 2026-11-11 | 2026-10-21 |  |  |
| CVE-2026-118066 | epss_0.02 | epss_0.02 | 2026-11-10 | 2026-11-07 |  |  |
