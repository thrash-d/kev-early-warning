# Live watch status

Last run 2026-12-02. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-01 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 349 | 221.3 | 7 | 7 | 7 | 100.0% [64.6%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 246 | 156.0 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 13 | 8.2 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 30 | 19.0 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 73 | 46.3 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 131 | 83.1 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 263 | 166.8 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-107654 | rule | nuclei | 2026-12-02 | 2026-11-21 |  |  |
| CVE-2026-112244 | rule | nuclei | 2026-12-02 | 2026-11-04 |  |  |
| CVE-2026-118754 | rule | nuclei | 2026-12-02 | 2026-10-28 |  |  |
| CVE-2026-122062 | rule | nuclei | 2026-12-02 | 2026-11-08 |  |  |
| CVE-2026-129171 | rule | nuclei | 2026-12-02 | 2026-11-13 |  |  |
| CVE-2026-39743 | rule | nuclei | 2026-12-02 | 2026-11-03 |  |  |
| CVE-2026-93389 | rule | nuclei | 2026-12-02 | 2026-11-05 |  |  |
| CVE-2026-101767 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-10-20 |  |  |
| CVE-2026-102359 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-06 |  |  |
| CVE-2026-104584 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-10-13 |  |  |
| CVE-2026-104585 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-10-13 |  |  |
| CVE-2026-104586 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-10-15 |  |  |
| CVE-2026-106125 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-27 |  |  |
| CVE-2026-107328 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-10-29 |  |  |
| CVE-2026-107484 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-12 |  |  |
| CVE-2026-113386 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-10-20 |  |  |
| CVE-2026-116928 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-10 |  |  |
| CVE-2026-118238 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-10-30 |  |  |
| CVE-2026-119757 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-05 |  |  |
| CVE-2026-124283 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-24 |  |  |
| CVE-2026-125812 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-25 |  |  |
| CVE-2026-137964 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-27 |  |  |
| CVE-2026-138392 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-30 |  |  |
| CVE-2026-48273 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-08 |  |  |
| CVE-2026-59823 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-16 |  |  |
| CVE-2026-69623 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-08 |  |  |
| CVE-2026-69676 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-08 |  |  |
| CVE-2026-76578 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-07 |  |  |
| CVE-2026-77367 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-19 |  |  |
| CVE-2026-78006 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-12 |  |  |
| CVE-2026-83542 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-05 |  |  |
| CVE-2026-87827 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-09 |  |  |
| CVE-2026-91843 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-16 |  |  |
| CVE-2026-93574 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-18 |  |  |
| CVE-2026-97160 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-09-26 |  |  |
| CVE-2026-99362 | epss_0.02 | epss_0.02 | 2026-12-01 | 2026-11-19 |  |  |
| CVE-2026-107328 | epss_0.03 | epss_0.03 | 2026-12-01 | 2026-10-29 |  |  |
| CVE-2026-110634 | epss_0.03 | epss_0.03 | 2026-12-01 | 2026-10-14 |  |  |
| CVE-2026-116928 | epss_0.03 | epss_0.03 | 2026-12-01 | 2026-11-10 |  |  |
| CVE-2026-124283 | epss_0.03 | epss_0.03 | 2026-12-01 | 2026-11-24 |  |  |
