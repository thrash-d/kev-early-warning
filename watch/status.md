# Live watch status

Last run 2026-11-09. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-09 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 113 | 137.6 | 4 | 4 | 4 | 100.0% [51.0%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 83 | 101.1 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 36.0, 11.2% |
| epss | 1 | 1.2 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 13 | 15.8 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 28 | 34.1 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.02 | 56 | 68.2 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 91 | 110.8 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-102268 | poc_or_hn | poc_2nd_owner | 2026-11-09 | 2026-09-28 |  |  |
| CVE-2026-102422 | poc_or_hn | poc_2nd_owner | 2026-11-09 | 2026-09-29 |  |  |
| CVE-2026-57845 | poc_or_hn | poc_2nd_owner | 2026-11-09 | 2026-10-23 |  |  |
| CVE-2026-63686 | poc_or_hn | poc_2nd_owner | 2026-11-09 | 2026-10-01 |  |  |
| CVE-2026-65339 | poc_or_hn | hn | 2026-11-09 | 2026-08-17 |  |  |
| CVE-2026-96760 | poc_or_hn | poc_2nd_owner | 2026-11-09 | 2026-09-28 |  |  |
| CVE-2026-102268 | rule | poc_2nd_owner | 2026-11-09 | 2026-09-28 |  |  |
| CVE-2026-102422 | rule | poc_2nd_owner | 2026-11-09 | 2026-09-29 |  |  |
| CVE-2026-118066 | rule | nuclei | 2026-11-09 | 2026-11-07 |  |  |
| CVE-2026-118267 | rule | nuclei | 2026-11-09 | 2026-11-07 |  |  |
| CVE-2026-57845 | rule | poc_2nd_owner | 2026-11-09 | 2026-10-23 |  |  |
| CVE-2026-63686 | rule | poc_2nd_owner | 2026-11-09 | 2026-10-01 |  |  |
| CVE-2026-96760 | rule | poc_2nd_owner | 2026-11-09 | 2026-09-28 |  |  |
| CVE-2026-112611 | poc_or_hn | poc_2nd_owner | 2026-11-08 | 2026-10-26 |  |  |
| CVE-2026-123488 | poc_or_hn | poc_2nd_owner | 2026-11-08 | 2026-11-06 |  |  |
| CVE-2026-13684 | poc_or_hn | poc_2nd_owner | 2026-11-08 | 2026-09-18 |  |  |
| CVE-2026-19553 | poc_or_hn | poc_2nd_owner | 2026-11-08 | 2026-09-30 |  |  |
| CVE-2026-112611 | rule | poc_2nd_owner | 2026-11-08 | 2026-10-26 |  |  |
| CVE-2026-116606 | rule | nuclei | 2026-11-08 | 2026-11-02 |  |  |
| CVE-2026-123488 | rule | poc_2nd_owner | 2026-11-08 | 2026-11-06 |  |  |
| CVE-2026-13684 | rule | poc_2nd_owner | 2026-11-08 | 2026-09-18 |  |  |
| CVE-2026-19553 | rule | poc_2nd_owner | 2026-11-08 | 2026-09-30 |  |  |
| CVE-2026-76268 | epss_0.05 | epss_0.05 | 2026-11-07 | 2026-10-07 |  |  |
| CVE-2026-120201 | epss_0.02 | epss_0.02 | 2026-11-06 | 2026-10-31 |  |  |
| CVE-2026-118423 | poc_or_hn | poc_2nd_owner | 2026-11-06 | 2026-11-06 |  |  |
| CVE-2026-121728 | poc_or_hn | hn | 2026-11-06 | 2026-11-03 |  |  |
| CVE-2026-19586 | poc_or_hn | poc_2nd_owner | 2026-11-06 | 2026-08-20 |  |  |
| CVE-2026-118423 | rule | poc_2nd_owner | 2026-11-06 | 2026-11-06 |  |  |
| CVE-2026-19586 | rule | poc_2nd_owner | 2026-11-06 | 2026-08-20 |  |  |
| CVE-2026-83844 | rule | poc_2nd_owner | 2026-11-06 | 2026-10-13 |  |  |
| CVE-2026-111560 | poc_or_hn | hn | 2026-11-05 | 2026-11-02 |  |  |
| CVE-2026-116606 | poc_or_hn | hn | 2026-11-05 | 2026-11-02 |  |  |
| CVE-2026-123158 | poc_or_hn | poc_2nd_owner | 2026-11-05 | 2026-11-05 | 2026-11-09 |  |
| CVE-2026-58868 | poc_or_hn | poc_2nd_owner | 2026-11-05 | 2026-11-02 |  |  |
| CVE-2026-83844 | poc_or_hn | hn | 2026-11-05 | 2026-10-13 |  |  |
| CVE-2026-93389 | poc_or_hn | hn | 2026-11-05 | 2026-11-05 |  |  |
| CVE-2026-109518 | rule | poc_2nd_owner | 2026-11-05 | 2026-11-04 |  |  |
| CVE-2026-115574 | rule | nuclei | 2026-11-05 | 2026-11-04 |  |  |
| CVE-2026-116548 | rule | nuclei | 2026-11-05 | 2026-10-31 |  |  |
| CVE-2026-118523 | rule | nuclei | 2026-11-05 | 2026-11-04 |  |  |
