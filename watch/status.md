# Live watch status

Last run 2026-12-25. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-25 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 490 | 210.1 | 13 | 14 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 370 | 158.6 | 14 | 14 | 0 | n/a | 36.1, 11.3% |
| epss | 26 | 11.1 | 2 | 2 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 52 | 22.3 | 5 | 5 | 0 | n/a | n/a |
| epss_0.03 | 118 | 50.6 | 6 | 6 | 0 | n/a | n/a |
| epss_0.02 | 220 | 94.3 | 7 | 7 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 384 | 164.6 | 12 | 13 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-141275 | epss | epss_0.10 | 2026-12-25 | 2026-12-08 |  |  |
| CVE-2026-142393 | epss | epss_0.10 | 2026-12-25 | 2026-12-08 |  |  |
| CVE-2026-151084 | epss | epss_0.10 | 2026-12-25 | 2026-12-13 |  |  |
| CVE-2026-105483 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-10-23 |  |  |
| CVE-2026-107233 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-22 |  |  |
| CVE-2026-13123 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-139968 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-151084 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-13 |  |  |
| CVE-2026-154967 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-155101 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-22 |  |  |
| CVE-2026-157866 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-22 |  |  |
| CVE-2026-158539 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158923 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158987 | epss_0.02 | epss_0.02 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-151084 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-13 |  |  |
| CVE-2026-155101 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-22 |  |  |
| CVE-2026-157027 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-22 |  |  |
| CVE-2026-158538 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158912 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158921 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158923 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158924 | epss_0.03 | epss_0.03 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-142393 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-08 |  |  |
| CVE-2026-151084 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-13 |  |  |
| CVE-2026-151113 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-17 |  |  |
| CVE-2026-155101 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-22 |  |  |
| CVE-2026-157914 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-22 |  |  |
| CVE-2026-158912 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158921 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-158924 | epss_0.05 | epss_0.05 | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-101107 | poc_or_hn | poc_2nd_owner | 2026-12-25 | 2026-11-12 |  |  |
| CVE-2026-14284 | poc_or_hn | poc_2nd_owner | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-159640 | poc_or_hn | poc_2nd_owner | 2026-12-25 | 2026-12-25 |  |  |
| CVE-2026-159651 | poc_or_hn | poc_2nd_owner | 2026-12-25 | 2026-12-25 |  |  |
| CVE-2026-101107 | rule | poc_2nd_owner | 2026-12-25 | 2026-11-12 |  |  |
| CVE-2026-119155 | rule | nuclei | 2026-12-25 | 2026-11-07 |  |  |
| CVE-2026-14284 | rule | poc_2nd_owner | 2026-12-25 | 2026-12-23 |  |  |
| CVE-2026-159640 | rule | poc_2nd_owner | 2026-12-25 | 2026-12-25 |  |  |
| CVE-2026-159651 | rule | poc_2nd_owner | 2026-12-25 | 2026-12-25 |  |  |
| CVE-2026-64854 | rule | nuclei | 2026-12-25 | 2026-12-07 |  |  |
