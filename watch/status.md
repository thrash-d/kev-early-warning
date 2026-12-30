# Live watch status

Last run 2026-12-30. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-30 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 515 | 206.3 | 14 | 15 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 394 | 157.8 | 15 | 15 | 0 | n/a | 36.1, 11.3% |
| epss | 35 | 14.0 | 2 | 2 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 57 | 22.8 | 5 | 5 | 0 | n/a | n/a |
| epss_0.03 | 124 | 49.7 | 6 | 6 | 0 | n/a | n/a |
| epss_0.02 | 309 | 123.8 | 8 | 8 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 408 | 163.4 | 13 | 14 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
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
| CVE-2026-162357 | poc_or_hn | poc_2nd_owner | 2026-12-30 | 2026-12-30 |  |  |
| CVE-2026-157840 | rule | poc_2nd_owner | 2026-12-30 | 2026-12-29 |  |  |
| CVE-2026-162357 | rule | poc_2nd_owner | 2026-12-30 | 2026-12-30 |  |  |
| CVE-2026-121278 | epss_0.02 | epss_0.02 | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-149118 | epss_0.02 | epss_0.02 | 2026-12-29 | 2026-12-27 |  |  |
| CVE-2026-121278 | epss_0.03 | epss_0.03 | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-121278 | epss_0.05 | epss_0.05 | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-160555 | epss_0.05 | epss_0.05 | 2026-12-29 | 2026-12-27 |  |  |
| CVE-2026-113929 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-14 |  |  |
| CVE-2026-141600 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-02 |  |  |
| CVE-2026-154827 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-17 |  |  |
| CVE-2026-157840 | poc_or_hn | hn | 2026-12-29 | 2026-12-29 |  |  |
| CVE-2026-159417 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-24 |  |  |
| CVE-2026-25302 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-10-06 |  |  |
| CVE-2026-79062 | poc_or_hn | hn | 2026-12-29 | 2026-12-14 |  |  |
| CVE-2026-80325 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-02 |  |  |
| CVE-2026-102738 | rule | nuclei | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-108107 | rule | nuclei | 2026-12-29 | 2026-10-09 |  |  |
| CVE-2026-113929 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-14 |  |  |
| CVE-2026-141600 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-02 |  |  |
| CVE-2026-154827 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-17 |  |  |
| CVE-2026-156125 | rule | nuclei | 2026-12-29 | 2026-12-20 |  |  |
| CVE-2026-159417 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-24 |  |  |
| CVE-2026-25302 | rule | poc_2nd_owner | 2026-12-29 | 2026-10-06 |  |  |
| CVE-2026-106582 | poc_or_hn | hn | 2026-12-28 | 2026-10-06 |  |  |
