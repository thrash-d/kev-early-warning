# Live watch status

Last run 2026-11-21. Started 2026-10-16; alerts count through 2027-01-13, final scoring 2027-07-12.
EPSS through 2026-11-21 (v2026.06.15). Rule, arms and baselines are in `FINDINGS.md` under "Live watch". `early_watch.py` writes this file.

| Arm | Alerts | Per month | Hits so far, KEV | Hits so far, KEV or honeypot | Matured | Precision, matured | Study: per month, precision |
|---|---|---|---|---|---|---|---|
| rule | 188 | 154.7 | 6 | 6 | 6 | 100.0% [61.0%-100.0%] | 40.8, 16.8% |
| poc_or_hn | 142 | 116.8 | 8 | 8 | 8 | 100.0% [67.6%-100.0%] | 36.0, 11.2% |
| epss | 13 | 10.7 | 0 | 0 | 0 | n/a | 32.0, 7.5% |
| epss_0.05 | 24 | 19.7 | 2 | 2 | 2 | 100.0% [34.2%-100.0%] | n/a |
| epss_0.03 | 53 | 43.6 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| epss_0.02 | 95 | 78.2 | 3 | 3 | 3 | 100.0% [43.8%-100.0%] | n/a |
| rule, CVSS 7+ not XSS | 145 | 119.3 | 5 | 5 | 5 | 100.0% [56.6%-100.0%] | 30.1, 20.3% |

EPSS arm closest in volume so far: epss_0.02 for rule, epss_0.02 for poc_or_hn. The verdict compares each with whichever EPSS arm is closest to it at the end of the run.

Hits so far is a floor until each alert's 180 days pass. Per month shows after 14 days. Precision brackets are 95% Wilson intervals. Rows other than rule and epss were added on 2026-10-16 before any outcome; see `FINDINGS.md`.

Recent alerts:

| CVE | Arm | Trigger | Signal | Published | KEV | Honeypot |
|---|---|---|---|---|---|---|
| CVE-2026-110264 | epss | epss_0.10 | 2026-11-21 | 2026-10-22 |  |  |
| CVE-2026-113425 | epss | epss_0.10 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-114938 | epss | epss_0.10 | 2026-11-21 | 2026-11-17 |  |  |
| CVE-2026-118539 | epss | epss_0.10 | 2026-11-21 | 2026-10-30 |  |  |
| CVE-2026-119618 | epss | epss_0.10 | 2026-11-21 | 2026-11-11 |  |  |
| CVE-2026-121810 | epss | epss_0.10 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-123007 | epss | epss_0.10 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-123633 | epss | epss_0.10 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-123634 | epss | epss_0.10 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-12507 | epss | epss_0.10 | 2026-11-21 | 2026-11-12 |  |  |
| CVE-2026-98432 | epss | epss_0.10 | 2026-11-21 | 2026-10-15 |  |  |
| CVE-2026-106023 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-11 |  |  |
| CVE-2026-110264 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-10-22 |  |  |
| CVE-2026-113425 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-114938 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-17 |  |  |
| CVE-2026-116690 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-10-27 |  |  |
| CVE-2026-118539 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-10-30 |  |  |
| CVE-2026-118899 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-119025 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-10-29 |  |  |
| CVE-2026-119618 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-11 |  |  |
| CVE-2026-120197 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-01 |  |  |
| CVE-2026-120231 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-01 |  |  |
| CVE-2026-120239 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-01 |  |  |
| CVE-2026-120240 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-01 |  |  |
| CVE-2026-120279 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-02 |  |  |
| CVE-2026-120344 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-02 |  |  |
| CVE-2026-121810 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-123488 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-06 |  |  |
| CVE-2026-123634 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-124450 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-08 |  |  |
| CVE-2026-126187 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-10 |  |  |
| CVE-2026-57193 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-10-26 |  |  |
| CVE-2026-58868 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-11-02 |  |  |
| CVE-2026-98432 | epss_0.02 | epss_0.02 | 2026-11-21 | 2026-10-15 |  |  |
| CVE-2026-102657 | epss_0.03 | epss_0.03 | 2026-11-21 | 2026-11-06 |  |  |
| CVE-2026-106023 | epss_0.03 | epss_0.03 | 2026-11-21 | 2026-11-11 |  |  |
| CVE-2026-110264 | epss_0.03 | epss_0.03 | 2026-11-21 | 2026-10-22 |  |  |
| CVE-2026-113425 | epss_0.03 | epss_0.03 | 2026-11-21 | 2026-11-18 |  |  |
| CVE-2026-114938 | epss_0.03 | epss_0.03 | 2026-11-21 | 2026-11-17 |  |  |
| CVE-2026-116692 | epss_0.03 | epss_0.03 | 2026-11-21 | 2026-10-27 |  |  |
