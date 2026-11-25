# Live watch status

Last run 2026-11-25. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-25 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 306 | 227.2 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 231 | 171.5 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 13 | 9.7 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 24 | 17.8 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 54 | 40.1 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 95 | 70.5 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 236 | 175.2 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-134401 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-135208 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-23 |  |  |
| CVE-2026-135300 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-23 |  |  |
| CVE-2026-135691 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-15638 | poc_or_hn | hn | 2026-11-25 | 2026-09-16 |  |  |
| CVE-2026-77918 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-99362 | poc_or_hn | hn | 2026-11-25 | 2026-11-19 |  |  |
| CVE-2022-51031 | rule | nuclei | 2026-11-25 | 2026-11-18 |  |  |
| CVE-2026-107844 | rule | nuclei | 2026-11-25 | 2026-10-09 |  |  |
| CVE-2026-110016 | rule | nuclei | 2026-11-25 | 2026-11-11 |  |  |
| CVE-2026-117566 | rule | nuclei | 2026-11-25 | 2026-10-27 |  |  |
| CVE-2026-120413 | rule | nuclei | 2026-11-25 | 2026-11-22 |  |  |
| CVE-2026-120735 | rule | nuclei | 2026-11-25 | 2026-11-18 |  |  |
| CVE-2026-123698 | rule | nuclei | 2026-11-25 | 2026-11-11 |  |  |
| CVE-2026-124426 | rule | nuclei | 2026-11-25 | 2026-11-08 |  |  |
| CVE-2026-129014 | rule | nuclei | 2026-11-25 | 2026-11-19 |  |  |
| CVE-2026-134401 | rule | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-134748 | rule | nuclei | 2026-11-25 | 2026-11-22 |  |  |
| CVE-2026-135208 | rule | poc_2nd_owner | 2026-11-25 | 2026-11-23 |  |  |
| CVE-2026-135300 | rule | poc_2nd_owner | 2026-11-25 | 2026-11-23 |  |  |
| CVE-2026-135691 | rule | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-52769 | rule | nuclei | 2026-11-25 | 2026-09-05 |  |  |
| CVE-2026-63644 | rule | nuclei | 2026-11-25 | 2026-11-09 |  |  |
| CVE-2026-71427 | rule | nuclei | 2026-11-25 | 2026-11-18 |  |  |
| CVE-2026-77244 | rule | nuclei | 2026-11-25 | 2026-09-22 |  |  |
| CVE-2026-77606 | rule | nuclei | 2026-11-25 | 2026-09-18 |  |  |
| CVE-2026-77616 | rule | nuclei | 2026-11-25 | 2026-09-18 |  |  |
| CVE-2026-77918 | rule | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-124286 | poc_or_hn | hn | 2026-11-24 | 2026-11-24 |  |  |
| CVE-2026-124851 | poc_or_hn | hn | 2026-11-24 | 2026-11-24 |  |  |
| CVE-2026-128138 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-19 |  |  |
| CVE-2026-129987 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-18 |  |  |
| CVE-2026-130007 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-18 |  |  |
| CVE-2026-131914 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-19 | 2026-11-24 |  |
| CVE-2026-134815 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-22 |  |  |
| CVE-2026-134827 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-22 |  |  |
| CVE-2026-134836 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-22 |  |  |
| CVE-2026-135175 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-23 |  |  |
| CVE-2026-135706 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-24 |  |  |
| CVE-2026-135722 | poc_or_hn | poc_2nd_owner | 2026-11-24 | 2026-11-24 |  |  |
