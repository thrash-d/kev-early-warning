# Live watch status

Last run 2026-12-17. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-17 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 452 | 218.4 | 12 | 13 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 347 | 167.7 | 13 | 13 | 0 | n/a | 36.1, 11.3% |
| epss | 20 | 9.7 | 1 | 1 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 40 | 19.3 | 4 | 4 | 0 | n/a | n/a |
| epss_0.03 | 99 | 47.8 | 5 | 5 | 0 | n/a | n/a |
| epss_0.02 | 185 | 89.4 | 7 | 7 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 353 | 170.6 | 11 | 12 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-126380 | epss_0.02 | epss_0.02 | 2026-12-17 | 2026-11-13 |  |  |
| CVE-2026-130526 | epss_0.02 | epss_0.02 | 2026-12-17 | 2026-12-08 |  |  |
| CVE-2026-83529 | epss_0.02 | epss_0.02 | 2026-12-17 | 2026-12-15 |  |  |
| CVE-2026-83529 | epss_0.03 | epss_0.03 | 2026-12-17 | 2026-12-15 |  |  |
| CVE-2026-112445 | poc_or_hn | poc_2nd_owner | 2026-12-17 | 2026-12-14 |  |  |
| CVE-2026-121016 | poc_or_hn | poc_2nd_owner | 2026-12-17 | 2026-11-24 |  |  |
| CVE-2026-121018 | poc_or_hn | poc_2nd_owner | 2026-12-17 | 2026-11-24 |  |  |
| CVE-2026-126083 | poc_or_hn | hn | 2026-12-17 | 2026-11-10 |  |  |
| CVE-2026-128988 | poc_or_hn | hn | 2026-12-17 | 2026-12-17 |  |  |
| CVE-2026-145678 | poc_or_hn | hn | 2026-12-17 | 2026-12-16 |  |  |
| CVE-2026-145682 | poc_or_hn | hn | 2026-12-17 | 2026-12-16 |  |  |
| CVE-2026-145683 | poc_or_hn | hn | 2026-12-17 | 2026-12-16 |  |  |
| CVE-2026-150630 | poc_or_hn | hn | 2026-12-17 | 2026-12-17 |  |  |
| CVE-2026-150691 | poc_or_hn | hn | 2026-12-17 | 2026-12-17 |  |  |
| CVE-2026-151070 | poc_or_hn | hn | 2026-12-17 | 2026-12-17 |  |  |
| CVE-2026-151113 | poc_or_hn | hn | 2026-12-17 | 2026-12-17 |  |  |
| CVE-2026-111975 | rule | nuclei | 2026-12-17 | 2026-11-21 |  |  |
| CVE-2026-112445 | rule | poc_2nd_owner | 2026-12-17 | 2026-12-14 |  |  |
| CVE-2026-121016 | rule | poc_2nd_owner | 2026-12-17 | 2026-11-24 |  |  |
| CVE-2026-121018 | rule | poc_2nd_owner | 2026-12-17 | 2026-11-24 |  |  |
| CVE-2026-137189 | rule | nuclei | 2026-12-17 | 2026-11-30 |  |  |
| CVE-2026-145179 | rule | nuclei | 2026-12-17 | 2026-12-04 |  |  |
| CVE-2026-145930 | rule | poc_2nd_owner | 2026-12-17 | 2026-12-16 |  |  |
| CVE-2026-94503 | rule | nuclei | 2026-12-17 | 2026-10-09 |  |  |
| CVE-2026-93680 | epss | epss_0.10 | 2026-12-16 | 2026-10-29 |  |  |
| CVE-2026-118203 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-12-05 |  |  |
| CVE-2026-120506 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-12-08 |  |  |
| CVE-2026-132152 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-12-08 |  |  |
| CVE-2026-132809 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-12-02 |  |  |
| CVE-2026-142443 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-12-02 |  |  |
| CVE-2026-142444 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-12-02 |  |  |
| CVE-2026-142640 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-12-05 |  |  |
| CVE-2026-70571 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-10-13 |  |  |
| CVE-2026-93399 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-09-25 |  |  |
| CVE-2026-93573 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-09-18 |  |  |
| CVE-2026-93579 | epss_0.02 | epss_0.02 | 2026-12-16 | 2026-09-18 |  |  |
| CVE-2026-132152 | epss_0.03 | epss_0.03 | 2026-12-16 | 2026-12-08 |  |  |
| CVE-2026-142640 | epss_0.03 | epss_0.03 | 2026-12-16 | 2026-12-05 |  |  |
| CVE-2026-147791 | epss_0.03 | epss_0.03 | 2026-12-16 | 2026-12-09 |  |  |
| CVE-2026-93573 | epss_0.03 | epss_0.03 | 2026-12-16 | 2026-09-18 |  |  |
