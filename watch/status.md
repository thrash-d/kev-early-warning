# Live watch status

Last run 2026-12-06. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-06 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 363 | 212.5 | 7 | 7 | 7 | 100.0% [64.6%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 265 | 155.1 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 14 | 8.2 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 31 | 18.1 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 79 | 46.2 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 143 | 83.7 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 275 | 161.0 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-102782 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-07 |  |  |
| CVE-2026-103956 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-02 |  |  |
| CVE-2026-104736 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-17 |  |  |
| CVE-2026-112866 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-10-24 |  |  |
| CVE-2026-123751 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-11-09 |  |  |
| CVE-2026-123807 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-11-09 |  |  |
| CVE-2026-99235 | poc_or_hn | poc_2nd_owner | 2026-12-06 | 2026-11-02 |  |  |
| CVE-2026-99235 | rule | poc_2nd_owner | 2026-12-06 | 2026-11-02 |  |  |
| CVE-2026-106023 | epss | epss_0.10 | 2026-12-05 | 2026-11-11 |  |  |
| CVE-2026-126752 | epss_0.02 | epss_0.02 | 2026-12-05 | 2026-11-18 |  |  |
| CVE-2026-135273 | epss_0.02 | epss_0.02 | 2026-12-05 | 2026-12-02 |  |  |
| CVE-2026-126752 | epss_0.03 | epss_0.03 | 2026-12-05 | 2026-11-18 |  |  |
| CVE-2026-135273 | epss_0.03 | epss_0.03 | 2026-12-05 | 2026-12-02 |  |  |
| CVE-2026-125615 | poc_or_hn | poc_2nd_owner | 2026-12-05 | 2026-12-01 |  |  |
| CVE-2026-125615 | rule | poc_2nd_owner | 2026-12-05 | 2026-12-01 |  |  |
| CVE-2026-121835 | epss_0.02 | epss_0.02 | 2026-12-04 | 2026-12-03 |  |  |
| CVE-2026-124827 | epss_0.03 | epss_0.03 | 2026-12-04 | 2026-12-02 |  |  |
| CVE-2026-125615 | epss_0.05 | epss_0.05 | 2026-12-04 | 2026-12-01 |  |  |
| CVE-2026-127148 | poc_or_hn | poc_2nd_owner | 2026-12-04 | 2026-11-30 |  |  |
| CVE-2026-137843 | poc_or_hn | hn | 2026-12-04 | 2026-12-03 |  |  |
| CVE-2026-97629 | poc_or_hn | poc_2nd_owner | 2026-12-04 | 2026-10-14 |  |  |
| CVE-2026-116331 | rule | poc_2nd_owner | 2026-12-04 | 2026-11-12 |  |  |
| CVE-2026-126752 | rule | nuclei | 2026-12-04 | 2026-11-18 |  |  |
| CVE-2026-127148 | rule | poc_2nd_owner | 2026-12-04 | 2026-11-30 |  |  |
| CVE-2026-135273 | rule | nuclei | 2026-12-04 | 2026-12-02 |  |  |
| CVE-2026-139281 | rule | poc_2nd_owner | 2026-12-04 | 2026-11-30 |  |  |
| CVE-2026-21606 | rule | nuclei | 2026-12-04 | 2026-11-17 |  |  |
| CVE-2026-97629 | rule | poc_2nd_owner | 2026-12-04 | 2026-10-14 |  |  |
| CVE-2026-100397 | epss_0.02 | epss_0.02 | 2026-12-03 | 2026-11-17 |  |  |
| CVE-2026-136706 | epss_0.02 | epss_0.02 | 2026-12-03 | 2026-11-25 |  |  |
| CVE-2026-100397 | epss_0.03 | epss_0.03 | 2026-12-03 | 2026-11-17 |  |  |
| CVE-2026-136858 | poc_or_hn | hn | 2026-12-03 | 2026-12-02 |  |  |
| CVE-2026-136998 | poc_or_hn | hn | 2026-12-03 | 2026-12-01 |  |  |
| CVE-2026-137330 | poc_or_hn | hn | 2026-12-03 | 2026-12-02 |  |  |
| CVE-2026-139281 | poc_or_hn | hn | 2026-12-03 | 2026-11-30 |  |  |
| CVE-2026-82489 | poc_or_hn | hn | 2026-12-03 | 2026-11-25 |  |  |
| CVE-2026-116069 | rule | nuclei | 2026-12-03 | 2026-10-25 |  |  |
| CVE-2026-126997 | rule | nuclei | 2026-12-03 | 2026-11-12 |  |  |
| CVE-2026-137330 | rule | poc_2nd_owner | 2026-12-03 | 2026-12-02 |  |  |
| CVE-2026-15090 | rule | nuclei | 2026-12-03 | 2026-10-15 |  |  |
