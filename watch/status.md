# Live watch status

Last run 2026-12-03. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-03 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 353 | 219.3 | 7 | 7 | 7 | 100.0% [64.6%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 252 | 156.5 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 13 | 8.1 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 30 | 18.6 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 76 | 47.2 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 140 | 87.0 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 266 | 165.2 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-100397 | epss_0.02 | epss_0.02 | 2026-12-03 | 2026-11-17 |  |  |
| CVE-2026-136706 | epss_0.02 | epss_0.02 | 2026-12-03 | 2026-11-25 |  |  |
| CVE-2026-100397 | epss_0.03 | epss_0.03 | 2026-12-03 | 2026-11-17 |  |  |
| CVE-2026-136858 | poc_or_hn | hn | 2026-12-03 | 2026-12-02 |  |  |
| CVE-2026-136998 | poc_or_hn | hn | 2026-12-03 | 2026-12-01 |  |  |
| CVE-2026-137330 | poc_or_hn | hn | 2026-12-03 | 2026-12-02 |  |  |
| CVE-2026-116069 | rule | nuclei | 2026-12-03 | 2026-10-25 |  |  |
| CVE-2026-126997 | rule | nuclei | 2026-12-03 | 2026-11-12 |  |  |
| CVE-2026-15090 | rule | nuclei | 2026-12-03 | 2026-10-15 |  |  |
| CVE-2026-100885 | epss_0.02 | epss_0.02 | 2026-12-02 | 2026-09-27 |  |  |
| CVE-2026-118898 | epss_0.02 | epss_0.02 | 2026-12-02 | 2026-11-25 |  |  |
| CVE-2026-130841 | epss_0.02 | epss_0.02 | 2026-12-02 | 2026-11-17 |  |  |
| CVE-2026-133637 | epss_0.02 | epss_0.02 | 2026-12-02 | 2026-11-30 |  |  |
| CVE-2026-133973 | epss_0.02 | epss_0.02 | 2026-12-02 | 2026-11-25 |  |  |
| CVE-2026-134401 | epss_0.02 | epss_0.02 | 2026-12-02 | 2026-11-24 |  |  |
| CVE-2026-140040 | epss_0.02 | epss_0.02 | 2026-12-02 | 2026-12-01 |  |  |
| CVE-2026-100885 | epss_0.03 | epss_0.03 | 2026-12-02 | 2026-09-27 |  |  |
| CVE-2026-125615 | epss_0.03 | epss_0.03 | 2026-12-02 | 2026-12-01 |  |  |
| CVE-2026-124827 | poc_or_hn | poc_2nd_owner | 2026-12-02 | 2026-12-02 |  |  |
| CVE-2026-107654 | rule | nuclei | 2026-12-02 | 2026-11-21 |  |  |
| CVE-2026-112244 | rule | nuclei | 2026-12-02 | 2026-11-04 |  |  |
| CVE-2026-118754 | rule | nuclei | 2026-12-02 | 2026-10-28 |  |  |
| CVE-2026-122062 | rule | nuclei | 2026-12-02 | 2026-11-08 |  |  |
| CVE-2026-124827 | rule | poc_2nd_owner | 2026-12-02 | 2026-12-02 |  |  |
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
