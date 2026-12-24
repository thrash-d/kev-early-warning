# Live watch status

Last run 2026-12-24. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-24 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 481 | 209.2 | 13 | 14 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 365 | 158.7 | 14 | 14 | 0 | n/a | 36.1, 11.3% |
| epss | 23 | 10.0 | 2 | 2 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 44 | 19.1 | 5 | 5 | 0 | n/a | n/a |
| epss_0.03 | 110 | 47.8 | 6 | 6 | 0 | n/a | n/a |
| epss_0.02 | 209 | 90.9 | 7 | 7 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 376 | 163.5 | 12 | 13 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-128050 | epss_0.02 | epss_0.02 | 2026-12-24 | 2026-12-01 |  |  |
| CVE-2026-157914 | epss_0.02 | epss_0.02 | 2026-12-24 | 2026-12-22 |  |  |
| CVE-2026-128050 | epss_0.03 | epss_0.03 | 2026-12-24 | 2026-12-01 |  |  |
| CVE-2026-157914 | epss_0.03 | epss_0.03 | 2026-12-24 | 2026-12-22 |  |  |
| CVE-2026-155101 | poc_or_hn | poc_2nd_owner | 2026-12-24 | 2026-12-22 |  |  |
| CVE-2026-141275 | rule | nuclei | 2026-12-24 | 2026-12-08 |  |  |
| CVE-2026-155101 | rule | poc_2nd_owner | 2026-12-24 | 2026-12-22 |  |  |
| CVE-2026-100382 | epss_0.02 | epss_0.02 | 2026-12-23 | 2026-09-25 |  |  |
| CVE-2026-156569 | epss_0.02 | epss_0.02 | 2026-12-23 | 2026-12-21 |  |  |
| CVE-2026-101767 | epss_0.03 | epss_0.03 | 2026-12-23 | 2026-10-20 |  |  |
| CVE-2026-156569 | epss_0.03 | epss_0.03 | 2026-12-23 | 2026-12-21 |  |  |
| CVE-2026-101767 | epss_0.05 | epss_0.05 | 2026-12-23 | 2026-10-20 |  |  |
| CVE-2026-12345 | poc_or_hn | hn | 2026-12-23 | 2026-09-29 |  |  |
| CVE-2026-141896 | poc_or_hn | hn | 2026-12-23 | 2026-12-09 |  |  |
| CVE-2026-158287 | poc_or_hn | hn | 2026-12-23 | 2026-12-22 |  |  |
| CVE-2026-128050 | rule | nuclei | 2026-12-23 | 2026-12-01 |  |  |
| CVE-2026-157914 | rule | nuclei | 2026-12-23 | 2026-12-22 |  |  |
| CVE-2026-97875 | rule | nuclei | 2026-12-23 | 2026-09-25 |  |  |
| CVE-2026-127507 | epss | epss_0.10 | 2026-12-22 | 2026-12-15 |  |  |
| CVE-2026-143945 | epss | epss_0.10 | 2026-12-22 | 2026-12-17 |  |  |
| CVE-2026-129291 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-11-19 |  |  |
| CVE-2026-129506 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-11-19 |  |  |
| CVE-2026-136570 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-12-08 |  |  |
| CVE-2026-142440 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-12-02 |  |  |
| CVE-2026-142450 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-12-02 |  |  |
| CVE-2026-150691 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-12-17 |  |  |
| CVE-2026-156216 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-12-21 |  |  |
| CVE-2026-156231 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-12-21 |  |  |
| CVE-2026-156347 | epss_0.02 | epss_0.02 | 2026-12-22 | 2026-12-21 |  |  |
| CVE-2026-150630 | epss_0.03 | epss_0.03 | 2026-12-22 | 2026-12-17 |  |  |
| CVE-2026-151113 | epss_0.03 | epss_0.03 | 2026-12-22 | 2026-12-17 |  |  |
| CVE-2026-143945 | epss_0.05 | epss_0.05 | 2026-12-22 | 2026-12-17 |  |  |
| CVE-2026-112554 | poc_or_hn | poc_2nd_owner | 2026-12-22 | 2026-10-26 |  |  |
| CVE-2026-114015 | poc_or_hn | poc_2nd_owner | 2026-12-22 | 2026-12-21 |  |  |
| CVE-2026-125632 | poc_or_hn | poc_2nd_owner | 2026-12-22 | 2026-12-22 |  |  |
| CVE-2026-156569 | poc_or_hn | poc_2nd_owner | 2026-12-22 | 2026-12-21 |  |  |
| CVE-2026-157312 | poc_or_hn | poc_2nd_owner | 2026-12-22 | 2026-12-22 |  |  |
| CVE-2026-97935 | poc_or_hn | poc_2nd_owner | 2026-12-22 | 2026-09-25 |  |  |
| CVE-2026-100382 | rule | nuclei | 2026-12-22 | 2026-09-25 |  |  |
| CVE-2026-112554 | rule | poc_2nd_owner | 2026-12-22 | 2026-10-26 |  |  |
