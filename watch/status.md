# Live watch status

Last run 2026-12-21. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-21 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 466 | 211.7 | 12 | 13 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 354 | 160.8 | 13 | 13 | 0 | n/a | 36.1, 11.3% |
| epss | 21 | 9.5 | 1 | 1 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 42 | 19.1 | 4 | 4 | 0 | n/a | n/a |
| epss_0.03 | 104 | 47.3 | 5 | 5 | 0 | n/a | n/a |
| epss_0.02 | 196 | 89.0 | 7 | 7 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 363 | 164.9 | 11 | 12 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-137307 | poc_or_hn | poc_2nd_owner | 2026-12-21 | 2026-11-26 |  |  |
| CVE-2026-123349 | rule | nuclei | 2026-12-21 | 2026-12-08 |  |  |
| CVE-2026-137307 | rule | poc_2nd_owner | 2026-12-21 | 2026-11-26 |  |  |
| CVE-2026-98499 | poc_or_hn | poc_2nd_owner | 2026-12-20 | 2026-10-18 |  |  |
| CVE-2026-98499 | rule | poc_2nd_owner | 2026-12-20 | 2026-10-18 |  |  |
| CVE-2026-128988 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-134120 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-08 |  |  |
| CVE-2026-141231 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-143945 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-150630 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-150728 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-151113 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-155113 | epss_0.02 | epss_0.02 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-128988 | epss_0.03 | epss_0.03 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-141231 | epss_0.03 | epss_0.03 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-143945 | epss_0.03 | epss_0.03 | 2026-12-19 | 2026-12-17 |  |  |
| CVE-2026-127507 | epss_0.02 | epss_0.02 | 2026-12-18 | 2026-12-15 |  |  |
| CVE-2026-127507 | epss_0.03 | epss_0.03 | 2026-12-18 | 2026-12-15 |  |  |
| CVE-2026-127507 | epss_0.05 | epss_0.05 | 2026-12-18 | 2026-12-15 |  |  |
| CVE-2026-107060 | poc_or_hn | hn | 2026-12-18 | 2026-10-29 |  |  |
| CVE-2026-114461 | poc_or_hn | hn | 2026-12-18 | 2026-12-15 |  |  |
| CVE-2026-85259 | poc_or_hn | poc_2nd_owner | 2026-12-18 | 2026-12-01 |  |  |
| CVE-2026-112363 | rule | nuclei | 2026-12-18 | 2026-10-19 |  |  |
| CVE-2026-116165 | rule | nuclei | 2026-12-18 | 2026-10-25 |  |  |
| CVE-2026-118421 | rule | nuclei | 2026-12-18 | 2026-11-12 |  |  |
| CVE-2026-143945 | rule | poc_2nd_owner | 2026-12-18 | 2026-12-17 |  |  |
| CVE-2026-61689 | rule | nuclei | 2026-12-18 | 2026-11-17 |  |  |
| CVE-2026-85259 | rule | poc_2nd_owner | 2026-12-18 | 2026-12-01 |  |  |
| CVE-2026-126380 | epss_0.02 | epss_0.02 | 2026-12-17 | 2026-11-13 |  |  |
| CVE-2026-130526 | epss_0.02 | epss_0.02 | 2026-12-17 | 2026-12-08 |  |  |
| CVE-2026-83529 | epss_0.02 | epss_0.02 | 2026-12-17 | 2026-12-15 |  |  |
| CVE-2026-83529 | epss_0.03 | epss_0.03 | 2026-12-17 | 2026-12-15 |  |  |
| CVE-2026-112445 | poc_or_hn | poc_2nd_owner | 2026-12-17 | 2026-12-14 |  |  |
| CVE-2026-121016 | poc_or_hn | poc_2nd_owner | 2026-12-17 | 2026-11-24 |  |  |
| CVE-2026-121018 | poc_or_hn | poc_2nd_owner | 2026-12-17 | 2026-11-24 |  |  |
| CVE-2026-126083 | poc_or_hn | hn | 2026-12-17 | 2026-11-10 |  |  |
| CVE-2026-128988 | poc_or_hn | hn | 2026-12-17 | 2026-12-17 |  |  |
| CVE-2026-137328 | poc_or_hn | poc_2nd_owner | 2026-12-17 | 2026-12-02 |  |  |
| CVE-2026-143945 | poc_or_hn | hn | 2026-12-17 | 2026-12-17 |  |  |
| CVE-2026-145678 | poc_or_hn | hn | 2026-12-17 | 2026-12-16 |  |  |
