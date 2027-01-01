# Live watch status

Last run 2027-01-01. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2027-01-01 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 524 | 204.5 | 14 | 15 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 405 | 158.1 | 15 | 15 | 0 | n/a | 36.1, 11.3% |
| epss | 35 | 13.7 | 2 | 2 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 57 | 22.2 | 5 | 5 | 0 | n/a | n/a |
| epss_0.03 | 125 | 48.8 | 6 | 6 | 0 | n/a | n/a |
| epss_0.02 | 310 | 121.0 | 8 | 8 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 417 | 162.7 | 13 | 14 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-143152 | poc_or_hn | poc_2nd_owner | 2027-01-01 | 2026-12-03 |  |  |
| CVE-2026-160414 | poc_or_hn | poc_2nd_owner | 2027-01-01 | 2026-12-26 |  |  |
| CVE-2026-82401 | poc_or_hn | poc_2nd_owner | 2027-01-01 | 2026-12-07 |  |  |
| CVE-2026-93680 | poc_or_hn | poc_2nd_owner | 2027-01-01 | 2026-10-29 |  |  |
| CVE-2026-143152 | rule | poc_2nd_owner | 2027-01-01 | 2026-12-03 |  |  |
| CVE-2026-160414 | rule | poc_2nd_owner | 2027-01-01 | 2026-12-26 |  |  |
| CVE-2026-82401 | rule | poc_2nd_owner | 2027-01-01 | 2026-12-07 |  |  |
| CVE-2026-157840 | epss_0.02 | epss_0.02 | 2026-12-31 | 2026-12-29 |  |  |
| CVE-2026-162121 | epss_0.03 | epss_0.03 | 2026-12-31 | 2026-12-30 |  |  |
| CVE-2026-137688 | poc_or_hn | poc_2nd_owner | 2026-12-31 | 2026-12-22 |  |  |
| CVE-2026-137719 | poc_or_hn | hn | 2026-12-31 | 2026-12-09 |  |  |
| CVE-2026-157642 | poc_or_hn | poc_2nd_owner | 2026-12-31 | 2026-12-22 |  |  |
| CVE-2026-160695 | poc_or_hn | poc_2nd_owner | 2026-12-31 | 2026-12-28 |  |  |
| CVE-2026-161950 | poc_or_hn | poc_2nd_owner | 2026-12-31 | 2026-12-29 |  |  |
| CVE-2026-137688 | rule | poc_2nd_owner | 2026-12-31 | 2026-12-22 |  |  |
| CVE-2026-157642 | rule | poc_2nd_owner | 2026-12-31 | 2026-12-22 |  |  |
| CVE-2026-160695 | rule | poc_2nd_owner | 2026-12-31 | 2026-12-28 |  |  |
| CVE-2026-161950 | rule | poc_2nd_owner | 2026-12-31 | 2026-12-29 |  |  |
| CVE-2026-149118 | epss | epss_0.10 | 2026-12-30 | 2026-12-27 |  |  |
| CVE-2026-149407 | epss | epss_0.10 | 2026-12-30 | 2026-12-21 |  |  |
| CVE-2026-102738 | epss_0.02 | epss_0.02 | 2026-12-30 | 2026-12-22 |  |  |
| CVE-2026-125632 | epss_0.02 | epss_0.02 | 2026-12-30 | 2026-12-22 |  |  |
| CVE-2026-149407 | epss_0.02 | epss_0.02 | 2026-12-30 | 2026-12-21 |  |  |
| CVE-2026-154397 | epss_0.02 | epss_0.02 | 2026-12-30 | 2026-12-28 |  |  |
| CVE-2026-156125 | epss_0.02 | epss_0.02 | 2026-12-30 | 2026-12-20 |  |  |
| CVE-2026-161349 | epss_0.02 | epss_0.02 | 2026-12-30 | 2026-12-29 |  |  |
| CVE-2026-102738 | epss_0.03 | epss_0.03 | 2026-12-30 | 2026-12-22 |  |  |
| CVE-2026-149118 | epss_0.03 | epss_0.03 | 2026-12-30 | 2026-12-27 |  |  |
| CVE-2026-149407 | epss_0.03 | epss_0.03 | 2026-12-30 | 2026-12-21 |  |  |
| CVE-2026-156125 | epss_0.03 | epss_0.03 | 2026-12-30 | 2026-12-20 |  |  |
| CVE-2026-149118 | epss_0.05 | epss_0.05 | 2026-12-30 | 2026-12-27 |  |  |
| CVE-2026-149407 | epss_0.05 | epss_0.05 | 2026-12-30 | 2026-12-21 |  |  |
| CVE-2026-156125 | epss_0.05 | epss_0.05 | 2026-12-30 | 2026-12-20 |  |  |
| CVE-2026-115422 | poc_or_hn | poc_2nd_owner | 2026-12-30 | 2026-11-30 |  |  |
| CVE-2026-162357 | poc_or_hn | poc_2nd_owner | 2026-12-30 | 2026-12-30 |  |  |
| CVE-2026-115422 | rule | poc_2nd_owner | 2026-12-30 | 2026-11-30 |  |  |
| CVE-2026-157840 | rule | poc_2nd_owner | 2026-12-30 | 2026-12-29 |  |  |
| CVE-2026-162357 | rule | poc_2nd_owner | 2026-12-30 | 2026-12-30 |  |  |
| CVE-2026-121278 | epss_0.02 | epss_0.02 | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-149118 | epss_0.02 | epss_0.02 | 2026-12-29 | 2026-12-27 |  |  |
