# Live watch status

Last run 2026-12-14. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-13 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 415 | 210.5 | 8 | 9 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 320 | 162.3 | 11 | 11 | 0 | n/a | 36.1, 11.3% |
| epss | 19 | 9.6 | 0 | 0 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 36 | 18.3 | 2 | 2 | 0 | n/a | n/a |
| epss_0.03 | 91 | 46.2 | 3 | 3 | 0 | n/a | n/a |
| epss_0.02 | 168 | 85.2 | 4 | 4 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 320 | 162.3 | 7 | 8 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-146431 | poc_or_hn | hn | 2026-12-14 | 2026-12-09 |  |  |
| CVE-2026-134882 | epss | epss_0.10 | 2026-12-13 | 2026-11-23 |  |  |
| CVE-2026-110796 | epss_0.02 | epss_0.02 | 2026-12-13 | 2026-12-08 |  |  |
| CVE-2026-134882 | epss_0.05 | epss_0.05 | 2026-12-13 | 2026-11-23 |  |  |
| CVE-2026-120201 | poc_or_hn | poc_2nd_owner | 2026-12-13 | 2026-10-31 |  |  |
| CVE-2026-132092 | poc_or_hn | hn | 2026-12-13 | 2026-12-02 |  |  |
| CVE-2026-142383 | poc_or_hn | poc_2nd_owner | 2026-12-13 | 2026-12-09 |  |  |
| CVE-2026-88965 | poc_or_hn | poc_2nd_owner | 2026-12-13 | 2026-12-09 |  |  |
| CVE-2026-94182 | poc_or_hn | poc_2nd_owner | 2026-12-13 | 2026-12-10 |  |  |
| CVE-2026-142383 | rule | poc_2nd_owner | 2026-12-13 | 2026-12-09 |  |  |
| CVE-2026-54237 | rule | nuclei | 2026-12-13 | 2026-09-17 |  |  |
| CVE-2026-88965 | rule | poc_2nd_owner | 2026-12-13 | 2026-12-09 |  |  |
| CVE-2026-94182 | rule | poc_2nd_owner | 2026-12-13 | 2026-12-10 |  |  |
| CVE-2023-54419 | epss_0.02 | epss_0.02 | 2026-12-12 | 2026-11-18 |  |  |
| CVE-2026-68524 | epss_0.02 | epss_0.02 | 2026-12-12 | 2026-11-05 |  |  |
| CVE-2023-54419 | epss_0.03 | epss_0.03 | 2026-12-12 | 2026-11-18 |  |  |
| CVE-2026-68524 | epss_0.03 | epss_0.03 | 2026-12-12 | 2026-11-05 |  |  |
| CVE-2026-122155 | poc_or_hn | hn | 2026-12-12 | 2026-12-10 |  |  |
| CVE-2026-88235 | poc_or_hn | poc_2nd_owner | 2026-12-12 | 2026-11-10 |  |  |
| CVE-2026-104798 | rule | nuclei | 2026-12-12 | 2026-10-16 |  |  |
| CVE-2026-110796 | rule | nuclei | 2026-12-12 | 2026-12-08 |  |  |
| CVE-2026-136270 | rule | poc_2nd_owner | 2026-12-12 | 2026-12-08 |  |  |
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
