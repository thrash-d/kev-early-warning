# Live watch status

Last run 2026-12-09. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-08 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 377 | 208.7 | 7 | 7 | 7 | 100.0% [64.6%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 280 | 155.0 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 16 | 8.9 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 31 | 17.2 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 82 | 45.4 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 148 | 81.9 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 286 | 158.3 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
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
| CVE-2026-142748 | poc_or_hn | hn | 2026-12-08 | 2026-12-08 |  |  |
| CVE-2026-145705 | poc_or_hn | hn | 2026-12-08 | 2026-12-08 |  |  |
| CVE-2026-121827 | rule | poc_2nd_owner | 2026-12-08 | 2026-12-04 |  |  |
| CVE-2026-125690 | rule | poc_2nd_owner | 2026-12-08 | 2026-12-07 |  |  |
| CVE-2026-130789 | rule | nuclei | 2026-12-08 | 2026-11-18 |  |  |
| CVE-2026-136113 | rule | nuclei | 2026-12-08 | 2026-11-27 |  |  |
| CVE-2026-136998 | rule | poc_2nd_owner | 2026-12-08 | 2026-12-01 |  |  |
| CVE-2026-143532 | rule | poc_2nd_owner | 2026-12-08 | 2026-12-07 |  |  |
| CVE-2026-106125 | poc_or_hn | poc_2nd_owner | 2026-12-07 | 2026-11-27 |  |  |
| CVE-2026-120779 | poc_or_hn | hn | 2026-12-07 | 2026-11-10 |  |  |
| CVE-2026-124002 | poc_or_hn | poc_2nd_owner | 2026-12-07 | 2026-11-12 |  |  |
| CVE-2026-125690 | poc_or_hn | hn | 2026-12-07 | 2026-12-07 |  |  |
| CVE-2026-143532 | poc_or_hn | hn | 2026-12-07 | 2026-12-07 |  |  |
| CVE-2026-145650 | poc_or_hn | hn | 2026-12-07 | 2026-12-06 |  |  |
| CVE-2026-73969 | poc_or_hn | poc_2nd_owner | 2026-12-07 | 2026-11-18 |  |  |
| CVE-2026-76268 | poc_or_hn | poc_2nd_owner | 2026-12-07 | 2026-10-07 |  |  |
| CVE-2026-84434 | poc_or_hn | poc_2nd_owner | 2026-12-07 | 2026-09-19 |  |  |
| CVE-2026-90898 | poc_or_hn | poc_2nd_owner | 2026-12-07 | 2026-09-14 |  |  |
| CVE-2026-94169 | poc_or_hn | poc_2nd_owner | 2026-12-07 | 2026-10-16 |  |  |
| CVE-2026-106125 | rule | poc_2nd_owner | 2026-12-07 | 2026-11-27 |  |  |
| CVE-2026-109586 | rule | nuclei | 2026-12-07 | 2026-11-26 |  |  |
| CVE-2026-123044 | rule | nuclei | 2026-12-07 | 2026-11-12 |  |  |
| CVE-2026-140348 | rule | nuclei | 2026-12-07 | 2026-12-01 |  |  |
| CVE-2026-14491 | rule | nuclei | 2026-12-07 | 2026-11-19 |  |  |
| CVE-2026-77295 | rule | nuclei | 2026-12-07 | 2026-11-18 |  |  |
| CVE-2026-102782 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-07 |  |  |
| CVE-2026-103956 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-02 |  |  |
| CVE-2026-104736 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-17 |  |  |
| CVE-2026-112866 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-24 |  |  |
