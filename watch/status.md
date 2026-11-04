# Live watch status

Last run 2026-11-04. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-04 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 87 | 132.4 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 62 | 94.4 | 4 | 4 | 4 | 100.0% [51.0%-100.0%] | 36.0, 11.2% |
| epss | 1 | 1.5 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 12 | 18.3 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 28 | 42.6 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.02 | 55 | 83.7 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 70 | 106.5 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-105740 | epss_0.02 | epss_0.02 | 2026-11-04 | 2026-10-05 |  |  |
| CVE-2026-76166 | epss_0.02 | epss_0.02 | 2026-11-04 | 2026-08-19 |  |  |
| CVE-2026-105740 | epss_0.03 | epss_0.03 | 2026-11-04 | 2026-10-05 |  |  |
| CVE-2026-109518 | poc_or_hn | hn | 2026-11-04 | 2026-11-04 |  |  |
| CVE-2026-118306 | poc_or_hn | poc_2nd_owner | 2026-11-04 | 2026-10-27 |  |  |
| CVE-2026-86596 | poc_or_hn | poc_2nd_owner | 2026-11-04 | 2026-11-02 |  |  |
| CVE-2026-118306 | rule | poc_2nd_owner | 2026-11-04 | 2026-10-27 |  |  |
| CVE-2026-118539 | rule | nuclei | 2026-11-04 | 2026-10-30 |  |  |
| CVE-2026-120446 | rule | nuclei | 2026-11-04 | 2026-11-02 |  |  |
| CVE-2026-58115 | rule | poc_2nd_owner | 2026-11-04 | 2026-08-11 |  |  |
| CVE-2026-86596 | rule | poc_2nd_owner | 2026-11-04 | 2026-11-02 |  |  |
| CVE-2026-75128 | epss_0.02 | epss_0.02 | 2026-11-03 | 2026-10-20 |  |  |
| CVE-2026-116512 | poc_or_hn | poc_2nd_owner | 2026-11-03 | 2026-10-31 |  |  |
| CVE-2026-58115 | poc_or_hn | hn | 2026-11-03 | 2026-08-11 |  |  |
| CVE-2026-105740 | rule | nuclei | 2026-11-03 | 2026-10-05 |  |  |
| CVE-2026-112866 | rule | nuclei | 2026-11-03 | 2026-10-24 |  |  |
| CVE-2026-116512 | rule | poc_2nd_owner | 2026-11-03 | 2026-10-31 |  |  |
| CVE-2026-116817 | rule | nuclei | 2026-11-03 | 2026-10-27 |  |  |
| CVE-2026-88804 | rule | nuclei | 2026-11-03 | 2026-09-28 |  |  |
| CVE-2026-116366 | rule | nuclei | 2026-11-02 | 2026-10-30 |  |  |
| CVE-2026-116690 | rule | nuclei | 2026-11-02 | 2026-10-27 |  |  |
| CVE-2026-53468 | rule | nuclei | 2026-11-02 | 2026-08-21 |  |  |
| CVE-2026-75128 | rule | nuclei | 2026-11-02 | 2026-10-20 |  |  |
| CVE-2026-105192 | poc_or_hn | poc_2nd_owner | 2026-11-01 | 2026-10-07 |  |  |
| CVE-2026-111585 | poc_or_hn | hn | 2026-11-01 | 2026-10-27 |  |  |
| CVE-2026-105192 | rule | poc_2nd_owner | 2026-11-01 | 2026-10-07 |  |  |
| CVE-2026-112816 | rule | poc_2nd_owner | 2026-11-01 | 2026-10-30 |  |  |
| CVE-2026-116155 | poc_or_hn | hn | 2026-10-31 | 2026-10-25 |  |  |
| CVE-2026-18649 | poc_or_hn | poc_2nd_owner | 2026-10-31 | 2026-08-06 |  |  |
| CVE-2026-18649 | rule | poc_2nd_owner | 2026-10-31 | 2026-08-06 |  |  |
| CVE-2026-34151 | epss_0.02 | epss_0.02 | 2026-10-30 | 2026-09-14 |  |  |
| CVE-2026-52356 | epss_0.02 | epss_0.02 | 2026-10-30 | 2026-10-23 |  |  |
| CVE-2026-87692 | epss_0.02 | epss_0.02 | 2026-10-30 | 2026-10-13 |  |  |
| CVE-2026-112705 | poc_or_hn | poc_2nd_owner | 2026-10-30 | 2026-10-26 |  |  |
| CVE-2026-112816 | poc_or_hn | hn | 2026-10-30 | 2026-10-30 |  |  |
| CVE-2026-116366 | poc_or_hn | hn | 2026-10-30 | 2026-10-30 |  |  |
| CVE-2026-58085 | poc_or_hn | hn | 2026-10-30 | 2026-08-19 |  |  |
| CVE-2026-82384 | poc_or_hn | poc_2nd_owner | 2026-10-30 | 2026-09-28 |  |  |
| CVE-2026-112705 | rule | poc_2nd_owner | 2026-10-30 | 2026-10-26 |  |  |
| CVE-2026-82384 | rule | poc_2nd_owner | 2026-10-30 | 2026-09-28 |  |  |
