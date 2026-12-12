# Live watch status

Last run 2026-12-12. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-12 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 410 | 215.2 | 8 | 9 | 9 | 100.0% [70.1%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 314 | 164.8 | 11 | 11 | 11 | 100.0% [74.1%-100.0%] | 36.0, 11.2% |
| epss | 18 | 9.4 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 35 | 18.4 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 91 | 47.8 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 167 | 87.6 | 4 | 4 | 4 | 100.0% [51.0%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 315 | 165.3 | 7 | 8 | 8 | 100.0% [67.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2023-54419 | epss_0.02 | epss_0.02 | 2026-12-12 | 2026-11-18 |  |  |
| CVE-2026-68524 | epss_0.02 | epss_0.02 | 2026-12-12 | 2026-11-05 |  |  |
| CVE-2023-54419 | epss_0.03 | epss_0.03 | 2026-12-12 | 2026-11-18 |  |  |
| CVE-2026-68524 | epss_0.03 | epss_0.03 | 2026-12-12 | 2026-11-05 |  |  |
| CVE-2026-122155 | poc_or_hn | hn | 2026-12-12 | 2026-12-10 |  |  |
| CVE-2026-88235 | poc_or_hn | poc_2nd_owner | 2026-12-12 | 2026-11-10 |  |  |
| CVE-2026-104798 | rule | nuclei | 2026-12-12 | 2026-10-16 |  |  |
| CVE-2026-110796 | rule | nuclei | 2026-12-12 | 2026-12-08 |  |  |
| CVE-2026-146603 | rule | nuclei | 2026-12-12 | 2026-12-07 |  |  |
| CVE-2026-88235 | rule | poc_2nd_owner | 2026-12-12 | 2026-11-10 |  |  |
| CVE-2017-20292 | epss_0.02 | epss_0.02 | 2026-12-11 | 2026-11-29 |  |  |
| CVE-2026-12368 | epss_0.02 | epss_0.02 | 2026-12-11 | 2026-12-10 |  |  |
| CVE-2026-132192 | epss_0.02 | epss_0.02 | 2026-12-11 | 2026-12-07 |  |  |
| CVE-2026-142383 | epss_0.02 | epss_0.02 | 2026-12-11 | 2026-12-09 |  |  |
| CVE-2026-148140 | epss_0.02 | epss_0.02 | 2026-12-11 | 2026-12-09 |  |  |
| CVE-2026-105697 | poc_or_hn | poc_2nd_owner | 2026-12-11 | 2026-10-05 |  |  |
| CVE-2026-129481 | poc_or_hn | hn | 2026-12-11 | 2026-11-19 |  |  |
| CVE-2026-136270 | poc_or_hn | hn | 2026-12-11 | 2026-12-08 |  |  |
| CVE-2026-143204 | poc_or_hn | poc_2nd_owner | 2026-12-11 | 2026-12-03 |  |  |
| CVE-2026-149213 | poc_or_hn | poc_2nd_owner | 2026-12-11 | 2026-12-10 |  |  |
| CVE-2023-54419 | rule | nuclei | 2026-12-11 | 2026-11-18 |  |  |
| CVE-2026-105697 | rule | poc_2nd_owner | 2026-12-11 | 2026-10-05 |  |  |
| CVE-2026-111182 | rule | poc_2nd_owner | 2026-12-11 | 2026-12-10 |  |  |
| CVE-2026-143204 | rule | poc_2nd_owner | 2026-12-11 | 2026-12-03 |  |  |
| CVE-2026-149213 | rule | poc_2nd_owner | 2026-12-11 | 2026-12-10 |  |  |
| CVE-2026-68524 | rule | nuclei | 2026-12-11 | 2026-11-05 |  |  |
| CVE-2026-145705 | epss | epss_0.10 | 2026-12-10 | 2026-12-08 |  |  |
| CVE-2026-126125 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-12-08 |  |  |
| CVE-2026-126126 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-12-08 |  |  |
| CVE-2026-126127 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-12-08 |  |  |
| CVE-2026-133300 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-12-04 |  |  |
| CVE-2026-140097 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-11-30 | 2026-12-11 |  |
| CVE-2026-145705 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-12-08 |  |  |
| CVE-2026-69515 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-12-04 |  |  |
| CVE-2026-89324 | epss_0.02 | epss_0.02 | 2026-12-10 | 2026-11-10 |  |  |
| CVE-2026-126124 | epss_0.03 | epss_0.03 | 2026-12-10 | 2026-12-08 |  |  |
| CVE-2026-133300 | epss_0.03 | epss_0.03 | 2026-12-10 | 2026-12-04 |  |  |
| CVE-2026-145705 | epss_0.03 | epss_0.03 | 2026-12-10 | 2026-12-08 |  |  |
| CVE-2026-89324 | epss_0.03 | epss_0.03 | 2026-12-10 | 2026-11-10 |  |  |
| CVE-2026-145705 | epss_0.05 | epss_0.05 | 2026-12-10 | 2026-12-08 |  |  |
