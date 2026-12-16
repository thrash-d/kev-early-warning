# Live watch status

Last run 2026-12-16. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-16 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 434 | 213.1 | 12 | 13 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 324 | 159.1 | 13 | 13 | 0 | n/a | 36.1, 11.3% |
| epss | 20 | 9.8 | 1 | 1 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 40 | 19.6 | 4 | 4 | 0 | n/a | n/a |
| epss_0.03 | 98 | 48.1 | 5 | 5 | 0 | n/a | n/a |
| epss_0.02 | 182 | 89.4 | 7 | 7 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 336 | 165.0 | 11 | 12 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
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
| CVE-2026-93574 | epss_0.03 | epss_0.03 | 2026-12-16 | 2026-09-18 |  |  |
| CVE-2026-96940 | epss_0.03 | epss_0.03 | 2026-12-16 | 2026-10-02 |  |  |
| CVE-2026-147791 | epss_0.05 | epss_0.05 | 2026-12-16 | 2026-12-09 |  |  |
| CVE-2026-93680 | epss_0.05 | epss_0.05 | 2026-12-16 | 2026-10-29 |  |  |
| CVE-2026-99362 | epss_0.05 | epss_0.05 | 2026-12-16 | 2026-11-19 |  |  |
| CVE-2026-86990 | poc_or_hn | hn | 2026-12-16 | 2026-10-26 |  |  |
| CVE-2026-97731 | poc_or_hn | hn | 2026-12-16 | 2026-09-25 |  |  |
| CVE-2026-126380 | rule | nuclei | 2026-12-16 | 2026-11-13 |  |  |
| CVE-2026-104927 | epss_0.02 | epss_0.02 | 2026-12-15 | 2026-11-20 |  |  |
| CVE-2026-114434 | epss_0.02 | epss_0.02 | 2026-12-15 | 2026-11-21 |  |  |
| CVE-2026-116625 | epss_0.02 | epss_0.02 | 2026-12-15 | 2026-12-10 |  |  |
| CVE-2026-116625 | epss_0.03 | epss_0.03 | 2026-12-15 | 2026-12-10 |  |  |
| CVE-2026-116625 | epss_0.05 | epss_0.05 | 2026-12-15 | 2026-12-10 |  |  |
| CVE-2026-100418 | rule | nuclei | 2026-12-15 | 2026-09-25 |  |  |
| CVE-2026-107659 | rule | nuclei | 2026-12-15 | 2026-10-16 |  |  |
| CVE-2026-118203 | rule | nuclei | 2026-12-15 | 2026-12-05 |  |  |
| CVE-2026-140098 | rule | nuclei | 2026-12-15 | 2026-11-30 |  |  |
| CVE-2026-142640 | rule | nuclei | 2026-12-15 | 2026-12-05 |  |  |
| CVE-2026-146431 | rule | poc_2nd_owner | 2026-12-15 | 2026-12-09 |  |  |
| CVE-2026-147683 | rule | nuclei | 2026-12-15 | 2026-12-09 |  |  |
| CVE-2026-147791 | rule | nuclei | 2026-12-15 | 2026-12-09 |  |  |
| CVE-2026-93680 | rule | nuclei | 2026-12-15 | 2026-10-29 |  |  |
| CVE-2026-146431 | poc_or_hn | hn | 2026-12-14 | 2026-12-09 |  |  |
| CVE-2026-103663 | rule | nuclei | 2026-12-14 | 2026-10-08 |  |  |
