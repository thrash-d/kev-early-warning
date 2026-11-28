# Live watch status

Last run 2026-11-28. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-28 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 320 | 221.4 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 239 | 165.3 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 13 | 9.0 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 25 | 17.3 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 57 | 39.4 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 102 | 70.6 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 246 | 170.2 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-133335 | epss_0.02 | epss_0.02 | 2026-11-28 | 2026-11-25 |  |  |
| CVE-2026-135788 | epss_0.02 | epss_0.02 | 2026-11-28 | 2026-11-24 |  |  |
| CVE-2026-123903 | epss_0.03 | epss_0.03 | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-137721 | epss_0.03 | epss_0.03 | 2026-11-28 | 2026-11-27 |  |  |
| CVE-2026-123903 | epss_0.05 | epss_0.05 | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-125812 | poc_or_hn | poc_2nd_owner | 2026-11-28 | 2026-11-25 |  |  |
| CVE-2026-133336 | poc_or_hn | poc_2nd_owner | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-125812 | rule | poc_2nd_owner | 2026-11-28 | 2026-11-25 |  |  |
| CVE-2026-133336 | rule | poc_2nd_owner | 2026-11-28 | 2026-11-26 |  |  |
| CVE-2026-123903 | epss_0.02 | epss_0.02 | 2026-11-27 | 2026-11-26 |  |  |
| CVE-2026-99233 | poc_or_hn | poc_2nd_owner | 2026-11-27 | 2026-11-02 |  |  |
| CVE-2026-120846 | rule | nuclei | 2026-11-27 | 2026-11-03 |  |  |
| CVE-2026-122060 | rule | nuclei | 2026-11-27 | 2026-11-08 |  |  |
| CVE-2026-123903 | rule | nuclei | 2026-11-27 | 2026-11-26 |  |  |
| CVE-2026-133335 | rule | nuclei | 2026-11-27 | 2026-11-25 |  |  |
| CVE-2026-75597 | rule | nuclei | 2026-11-27 | 2026-10-09 |  |  |
| CVE-2026-99233 | rule | poc_2nd_owner | 2026-11-27 | 2026-11-02 |  |  |
| CVE-2026-99362 | rule | poc_2nd_owner | 2026-11-27 | 2026-11-19 |  |  |
| CVE-2026-103782 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-23 |  |  |
| CVE-2026-129514 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-24 |  |  |
| CVE-2026-135208 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-23 |  |  |
| CVE-2026-63644 | epss_0.02 | epss_0.02 | 2026-11-26 | 2026-11-09 |  |  |
| CVE-2026-129514 | epss_0.03 | epss_0.03 | 2026-11-26 | 2026-11-24 |  |  |
| CVE-2026-128064 | poc_or_hn | poc_2nd_owner | 2026-11-26 | 2026-11-19 |  |  |
| CVE-2026-129991 | poc_or_hn | poc_2nd_owner | 2026-11-26 | 2026-11-18 |  |  |
| CVE-2026-61725 | poc_or_hn | poc_2nd_owner | 2026-11-26 | 2026-10-30 |  |  |
| CVE-2026-98941 | poc_or_hn | hn | 2026-11-26 | 2026-10-23 |  |  |
| CVE-2026-116207 | rule | nuclei | 2026-11-26 | 2026-10-25 |  |  |
| CVE-2026-128064 | rule | poc_2nd_owner | 2026-11-26 | 2026-11-19 |  |  |
| CVE-2026-129991 | rule | poc_2nd_owner | 2026-11-26 | 2026-11-18 |  |  |
| CVE-2026-61725 | rule | poc_2nd_owner | 2026-11-26 | 2026-10-30 |  |  |
| CVE-2026-134401 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-135157 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-23 |  |  |
| CVE-2026-135208 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-23 |  |  |
| CVE-2026-135300 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-23 |  |  |
| CVE-2026-135691 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-15638 | poc_or_hn | hn | 2026-11-25 | 2026-09-16 |  |  |
| CVE-2026-77918 | poc_or_hn | poc_2nd_owner | 2026-11-25 | 2026-11-24 |  |  |
| CVE-2026-99362 | poc_or_hn | hn | 2026-11-25 | 2026-11-19 |  |  |
| CVE-2022-51031 | rule | nuclei | 2026-11-25 | 2026-11-18 |  |  |
