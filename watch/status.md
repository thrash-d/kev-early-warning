# Live watch status

Last run 2026-12-10. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-09 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 394 | 214.2 | 8 | 9 | 9 | 100.0% [70.1%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 301 | 163.6 | 9 | 9 | 9 | 100.0% [70.1%-100.0%] | 36.0, 11.2% |
| epss | 17 | 9.2 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 34 | 18.5 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 85 | 46.2 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 152 | 82.6 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 299 | 162.5 | 7 | 8 | 8 | 100.0% [67.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-140097 | poc_or_hn | hn | 2026-12-10 | 2026-11-30 |  |  |
| CVE-2026-125615 | epss | epss_0.10 | 2026-12-09 | 2026-12-01 |  |  |
| CVE-2026-105966 | epss_0.02 | epss_0.02 | 2026-12-09 | 2026-11-30 |  |  |
| CVE-2026-146728 | epss_0.02 | epss_0.02 | 2026-12-09 | 2026-12-08 |  |  |
| CVE-2026-146732 | epss_0.02 | epss_0.02 | 2026-12-09 | 2026-12-08 |  |  |
| CVE-2026-78159 | epss_0.02 | epss_0.02 | 2026-12-09 | 2026-09-12 |  |  |
| CVE-2026-125690 | epss_0.03 | epss_0.03 | 2026-12-09 | 2026-12-07 |  |  |
| CVE-2026-78006 | epss_0.03 | epss_0.03 | 2026-12-09 | 2026-09-12 |  |  |
| CVE-2026-78159 | epss_0.03 | epss_0.03 | 2026-12-09 | 2026-09-12 |  |  |
| CVE-2026-125690 | epss_0.05 | epss_0.05 | 2026-12-09 | 2026-12-07 |  |  |
| CVE-2026-78006 | epss_0.05 | epss_0.05 | 2026-12-09 | 2026-09-12 |  |  |
| CVE-2026-78159 | epss_0.05 | epss_0.05 | 2026-12-09 | 2026-09-12 |  |  |
| CVE-2026-124275 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-134928 | poc_or_hn | hn | 2026-12-09 | 2026-12-03 |  |  |
| CVE-2026-137663 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-141128 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-141132 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-141133 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-141135 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-141138 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-142118 | poc_or_hn | poc_2nd_owner | 2026-12-09 | 2026-12-07 |  |  |
| CVE-2026-143466 | poc_or_hn | hn | 2026-12-09 | 2026-12-07 |  |  |
| CVE-2026-147927 | poc_or_hn | hn | 2026-12-09 | 2026-12-09 |  |  |
| CVE-2026-111925 | rule | nuclei | 2026-12-09 | 2026-10-19 |  |  |
| CVE-2026-123135 | rule | nuclei | 2026-12-09 | 2026-11-05 |  |  |
| CVE-2026-130796 | rule | nuclei | 2026-12-09 | 2026-11-17 |  |  |
| CVE-2026-142118 | rule | poc_2nd_owner | 2026-12-09 | 2026-12-07 |  |  |
| CVE-2026-83560 | rule | nuclei | 2026-12-09 | 2026-09-30 |  |  |
| CVE-2026-89324 | rule | nuclei | 2026-12-09 | 2026-11-10 |  |  |
| CVE-2026-121827 | epss | epss_0.10 | 2026-12-08 | 2026-12-04 |  |  |
| CVE-2026-125812 | epss | epss_0.10 | 2026-12-08 | 2026-11-25 |  |  |
| CVE-2026-116512 | epss_0.02 | epss_0.02 | 2026-12-08 | 2026-10-31 |  |  |
| CVE-2026-127148 | epss_0.02 | epss_0.02 | 2026-12-08 | 2026-11-30 |  |  |
| CVE-2026-137330 | epss_0.02 | epss_0.02 | 2026-12-08 | 2026-12-02 |  |  |
| CVE-2026-140348 | epss_0.02 | epss_0.02 | 2026-12-08 | 2026-12-01 |  |  |
| CVE-2026-14491 | epss_0.02 | epss_0.02 | 2026-12-08 | 2026-11-19 |  |  |
| CVE-2026-116512 | epss_0.03 | epss_0.03 | 2026-12-08 | 2026-10-31 |  |  |
| CVE-2026-140348 | epss_0.03 | epss_0.03 | 2026-12-08 | 2026-12-01 |  |  |
| CVE-2026-145770 | epss_0.03 | epss_0.03 | 2026-12-08 | 2026-12-07 |  |  |
| CVE-2026-121827 | poc_or_hn | poc_2nd_owner | 2026-12-08 | 2026-12-04 |  |  |
