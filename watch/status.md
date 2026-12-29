# Live watch status

Last run 2026-12-29. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-12-29 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 509 | 206.6 | 13 | 14 | 0 | n/a | 40.9, 17.0% |
| poc_or_hn | 387 | 157.1 | 14 | 14 | 0 | n/a | 36.1, 11.3% |
| epss | 33 | 13.4 | 2 | 2 | 0 | n/a | 32.1, 7.7% |
| epss_0.05 | 54 | 21.9 | 5 | 5 | 0 | n/a | n/a |
| epss_0.03 | 120 | 48.7 | 6 | 6 | 0 | n/a | n/a |
| epss_0.02 | 303 | 123.0 | 8 | 8 | 0 | n/a | n/a |
| rule, CVSS 7+ not XSS | 402 | 163.2 | 12 | 13 | 0 | n/a | 30.1, 20.4% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-121278 | epss_0.02 | epss_0.02 | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-149118 | epss_0.02 | epss_0.02 | 2026-12-29 | 2026-12-27 |  |  |
| CVE-2026-121278 | epss_0.03 | epss_0.03 | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-121278 | epss_0.05 | epss_0.05 | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-160555 | epss_0.05 | epss_0.05 | 2026-12-29 | 2026-12-27 |  |  |
| CVE-2026-113929 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-14 |  |  |
| CVE-2026-141600 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-02 |  |  |
| CVE-2026-154827 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-17 |  |  |
| CVE-2026-159417 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-12-24 |  |  |
| CVE-2026-25302 | poc_or_hn | poc_2nd_owner | 2026-12-29 | 2026-10-06 |  |  |
| CVE-2026-79062 | poc_or_hn | hn | 2026-12-29 | 2026-12-14 |  |  |
| CVE-2026-102738 | rule | nuclei | 2026-12-29 | 2026-12-22 |  |  |
| CVE-2026-108107 | rule | nuclei | 2026-12-29 | 2026-10-09 |  |  |
| CVE-2026-113929 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-14 |  |  |
| CVE-2026-141600 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-02 |  |  |
| CVE-2026-154827 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-17 |  |  |
| CVE-2026-156125 | rule | nuclei | 2026-12-29 | 2026-12-20 |  |  |
| CVE-2026-159417 | rule | poc_2nd_owner | 2026-12-29 | 2026-12-24 |  |  |
| CVE-2026-25302 | rule | poc_2nd_owner | 2026-12-29 | 2026-10-06 |  |  |
| CVE-2026-106582 | poc_or_hn | hn | 2026-12-28 | 2026-10-06 |  |  |
| CVE-2026-113824 | poc_or_hn | poc_2nd_owner | 2026-12-28 | 2026-11-23 |  |  |
| CVE-2026-142612 | poc_or_hn | poc_2nd_owner | 2026-12-28 | 2026-12-02 |  |  |
| CVE-2026-160205 | poc_or_hn | hn | 2026-12-28 | 2026-12-26 |  |  |
| CVE-2026-160591 | poc_or_hn | poc_2nd_owner | 2026-12-28 | 2026-12-27 |  |  |
| CVE-2026-84255 | poc_or_hn | poc_2nd_owner | 2026-12-28 | 2026-12-28 |  |  |
| CVE-2026-99223 | poc_or_hn | poc_2nd_owner | 2026-12-28 | 2026-11-02 |  |  |
| CVE-2026-113824 | rule | poc_2nd_owner | 2026-12-28 | 2026-11-23 |  |  |
| CVE-2026-142612 | rule | poc_2nd_owner | 2026-12-28 | 2026-12-02 |  |  |
| CVE-2026-160591 | rule | poc_2nd_owner | 2026-12-28 | 2026-12-27 |  |  |
| CVE-2026-84255 | rule | poc_2nd_owner | 2026-12-28 | 2026-12-28 |  |  |
| CVE-2026-99223 | rule | poc_2nd_owner | 2026-12-28 | 2026-11-02 |  |  |
| CVE-2026-132566 | epss_0.03 | epss_0.03 | 2026-12-27 | 2026-12-08 |  |  |
| CVE-2026-160086 | poc_or_hn | poc_2nd_owner | 2026-12-27 | 2026-12-26 |  |  |
| CVE-2026-98937 | poc_or_hn | poc_2nd_owner | 2026-12-27 | 2026-10-23 |  |  |
| CVE-2026-160086 | rule | poc_2nd_owner | 2026-12-27 | 2026-12-26 |  |  |
| CVE-2026-98937 | rule | poc_2nd_owner | 2026-12-27 | 2026-10-23 |  |  |
| CVE-2026-107328 | epss | epss_0.10 | 2026-12-26 | 2026-10-29 |  |  |
| CVE-2026-121385 | epss | epss_0.10 | 2026-12-26 | 2026-11-20 |  |  |
| CVE-2026-129514 | epss | epss_0.10 | 2026-12-26 | 2026-11-24 |  |  |
| CVE-2026-133493 | epss | epss_0.10 | 2026-12-26 | 2026-11-20 |  |  |
