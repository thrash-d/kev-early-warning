# Findings log

Results in the order they were produced. Each entry names the script that
reproduces it. Data cutoff: EPSS 2026-10-14, KEV 2026-10-15.

## Replication of prior work

Script: `replicate.py`. Target: the Barracuda "KEV gap" post. KEV additions 2023-01-01 to 2026-07-23, EPSS history capped at 2026-07-23,
threshold 0.10.

| CVE filter | n | EPSS first | KEV first | Never | Lead mean / median |
|---|---|---|---|---|---|
| None | 787 | 25.3% | 62.3% | 12.5% | 577 / 407 days |
| Published since 2022 | 654 | 15.6% | 71.1% | 13.3% | 133 / 60 days |
| Published since 2023 | 622 | 14.6% | 71.7% | 13.7% | 116 / 51 days |
| Barracuda | ~740 | 19% | 57% | 23% | 201 / not given |

- The direction reproduces: EPSS crosses 0.10 before listing for a minority
  of KEV CVEs.
- The "never" share does not reproduce. Barracuda's data source is not stated.
- Pooled mean lead time depends mostly on CVE age. Report lead time by age
  cohort.

## Event study

Script: `event_study.py`. Chart: `figures/event_study.png`. EPSS is flat in the 60 days before listing and jumps on the listing day.

| CVE age at listing | n | Share EPSS >= 0.10, day -1 to day +7 |
|---|---|---|
| Up to 90 days | 646 | 15.4% to 36.8% |
| 90 days to 2 years | 234 | 28.2% to 48.7% |
| Over 2 years | 375 | 54.5% to 63.0% |

## The post-listing jump starts with the 2023 model

Script: `phase2.py`. Share EPSS >= 0.10 from day -1 to day +7, by CVE age and model era at listing:

| Cohort | v2022.01.01 | v2023.03.01 | v2025.03.14 |
|---|---|---|---|
| Up to 90 days | 39.0% to 32.4% | 10.6% to 28.9% | 15.7% to 52.0% |
| 90 days to 2 years | 25.0% to 26.7% | 24.7% to 53.2% | 32.8% to 74.1% |
| Over 2 years | 54.7% to 54.7% | 41.5% to 62.2% | 69.8% to 90.5% |

The jump is absent in every cohort under v2022 and present in every cohort
from v2023 on. Cohort mix does not explain it. This matches the EPSS v3 paper,
which lists KEV membership as an input feature.

## Warning skill

Script: `phase2.py`. KEV listings 2022-01-01 to 2026-10-14, backfill batches excluded. Warnings are
first upward crossings of the threshold from 2022-01-01 to 2025-10-14. A
warning counts as a hit when the CVE enters KEV within 365 days after it.
CVEs already in KEV at crossing are excluded.

Corrected 2026-10-15. An earlier version averaged the crossing check without
`coalesce`, which dropped KEV CVEs that never crossed from the denominator and
overstated POD by 1 to 8 points. Lead times, volume and FAR were unaffected.

| Threshold | POD | Lead median [IQR] | Warnings/month | FAR | Warnings on model-switch days |
|---|---|---|---|---|---|
| 0.01 | 65.2% | 223 [64-503] | 1,518 | 99.8% | 23.4% |
| 0.05 | 48.4% | 224 [64-521] | 1,212 | 99.7% | 50.7% |
| 0.10 | 41.3% | 198 [61-527] | 860 | 99.6% | 48.4% |
| 0.20 | 33.0% | 199 [60-527] | 502 | 99.5% | 47.3% |
| 0.50 | 22.5% | 199 [52-544] | 249 | 99.1% | 58.6% |

- FAR counts a warning as false when the CVE is not in KEV within 365 days.
  KEV is incomplete, so FAR is an upper bound on true false alarms.
- Model switches cause alert storms. Raw upward 0.10 crossings: 5,333 on
  2023-03-07 and 10,428 on 2025-03-17, against 25 on 2024-06-12.
- Without switch days, precision is 0.44% at 0.10 (443 warnings/month) and
  0.98% at 0.50 (103 warnings/month). The one-year base rate is about 0.083%,
  so lift is about 5x and 12x. Treat lift as approximate.

Lead time at 0.10 by CVE age at listing:

| Cohort | n | POD | Lead median [IQR] |
|---|---|---|---|
| Up to 90 days | 364 | 15.9% | 12 [4-30] days |
| 90 days to 2 years | 227 | 38.3% | 149 [82-272] days |
| Over 2 years | 361 | 68.7% | 356 [110-973] days |

Most of the pooled POD comes from old CVEs. For CVEs up to 90 days old, EPSS
warns before listing 15.9% of the time, with a median lead of 12 days.

## Inflation from current scores

Script: `inflation.py`. Share of KEV CVEs (2022-01-01 to 2026-09-30,
backfill excluded) at or above a threshold, using the score from
the day before listing against the score on 2026-10-14:

| Window | n | Threshold | Day before listing | Current score | Ratio |
|---|---|---|---|---|---|
| 2022 on | 943 | 0.10 | 33.0% | 77.1% | 2.3x |
| 2022 on | 943 | 0.50 | 19.9% | 52.7% | 2.6x |
| v2023 era on | 618 | 0.10 | 26.7% | 74.3% | 2.8x |
| v2023 era on | 618 | 0.50 | 17.6% | 51.5% | 2.9x |

Evaluations that score EPSS against KEV with current scores overstate what a
defender saw in time by 2.3x to 2.9x.

## Who warns first

Scripts: `signals.py` builds first-seen dates per source; `shootout.py` runs
the comparison. Sources: nuclei-templates and Metasploit first-parent git
history, PoC-in-GitHub repo creation dates, Exploit-DB `date_published`, MSRC
CVRF `Exploited:Yes`, and the Project Zero 0-day sheet (date patched).

Spot checks match public timelines. CVE-2021-44228: GitHub PoC 2021-12-09,
nuclei 2021-12-11. CVE-2024-3400: GitHub PoC 2024-04-13, nuclei 2024-04-16.

Fresh KEV CVEs (published up to 90 days before listing), listings 2022-01-01
to 2026-10-14, n=643. Share by when the signal first appeared:

| Signal | >30d before | 8-30d | 2-7d | 1d | Same day | After | Never | Median lead |
|---|---|---|---|---|---|---|---|---|
| PoC on GitHub | 6.7% | 9.0% | 7.8% | 2.2% | 5.4% | 30.6% | 38.3% | 11d |
| nuclei template | 3.3% | 5.8% | 4.5% | 1.4% | 1.9% | 17.4% | 65.8% | 14d |
| Metasploit module | 1.6% | 1.6% | 0.9% | 0.3% | 0.3% | 17.1% | 78.2% | 22d |
| Exploit-DB | 0.3% | 0.3% | 0.0% | 0.0% | 0.0% | 8.7% | 90.7% | 32d |
| Any of the four | 8.1% | 9.8% | 8.1% | 2.3% | 5.3% | 33.7% | 32.7% | 14d |
| EPSS >= 0.10 | 2.2% | 3.6% | 2.6% | 0.6% | 0.5% | 74.3% | 16.2% | 12d |

This table's denominator includes fresh CVEs with no EPSS score before
listing, so EPSS POD here (9.0%) is lower than the 15.9% above.

Precision for signals first seen 2022-01-01 to 2025-10-14 (hit = KEV within
365 days):

| Signal | Signals/month | Precision |
|---|---|---|
| Metasploit module | 9.0 | 13.4% |
| nuclei template | 53.4 | 4.5% |
| PoC on GitHub | 107.2 | 3.5% |
| Exploit-DB | 17.2 | 2.4% |
| EPSS >= 0.10, switch days excluded | 443 | 0.44% |
| EPSS >= 0.50, switch days excluded | 103 | 0.98% |

EPSS on the day before listing, for fresh KEV CVEs whose signal appeared at
least 2 days earlier:

| Signal present | n | Median EPSS day -1 | Share EPSS >= 0.10 | Median signal lead |
|---|---|---|---|---|
| PoC on GitHub | 153 | 0.0186 | 31.5% | 15d |
| nuclei template | 88 | 0.0994 | 50.0% | 14.5d |
| Metasploit module | 26 | 0.6252 | 76.9% | 26d |

EPSS responds to Metasploit modules but scores most CVEs with a public GitHub
PoC below 0.10, a median of 15 days before listing.

## Vendor flag to KEV lag

Script: `shootout.py`.

| Source | n | Median lag | KEV same day or earlier | Within 1 day | Within 7 days | Max |
|---|---|---|---|---|---|---|
| MSRC `Exploited:Yes` | 114 | 0 days | 78.9% | 89.5% | 94.7% | 90 days |
| Project Zero 0-day | 203 | 1 day | 34.5% | 53.7% | 86.7% | 199 days |

Once a major vendor says a bug is exploited, CISA usually lists it the same day
or the next. Day granularity cannot resolve hours.

MSRC's monthly files also carry other vendors' CVEs and ADV advisories. A CVE
counts as Microsoft's here when its "Issuing CNA" note is Microsoft, or when
it has no such note, which is the case only in older files. Dates are UTC.

Microsoft CVEs that MSRC marks `Exploited:Yes` but KEV doesn't list: 3 in all.

| Year flagged | Count | CVEs |
|---|---|---|
| 2023 | 1 | CVE-2023-24932 |
| 2024 | 2 | CVE-2024-26234, CVE-2024-43491 |

KEV entries with vendor Microsoft that MSRC never marked `Exploited:Yes`,
backfill batches excluded: 138. Release is the earliest revision date for the
CVE in any MSRC monthly file. Those files start in 2017, so 60 older CVEs have
no release date and are left out of the median.

| Year listed | Count | With a release date | Median days, release to KEV |
|---|---|---|---|
| 2022 | 85 | 41 | 889 |
| 2023 | 6 | 4 | 119.5 |
| 2024 | 13 | 12 | 236 |
| 2025 | 14 | 9 | 132 |
| 2026 | 20 | 12 | 95 |
| All | 138 | 78 | 326 |

- Only 3 Microsoft CVEs that MSRC flagged as exploited are missing from KEV.
- Most Microsoft KEV entries that MSRC never flagged were listed months or
  years after release. They read as later exploitation of old bugs, not
  zero-days that MSRC missed.

## Robustness of the PoC result

Script: `robustness.py`. Fresh KEV CVEs as above. PoC filters use only facts
known at signal time: repo creation date, fork flag, owner, and NVD
publication date. Intervals are 95% bootstrap intervals, resampled by CVE.

Survivorship: weekly snapshots of the PoC-in-GitHub history from 2021-01-01
list 39,376 (CVE, repo) pairs. 13,561 of them are gone from the current
snapshot. The table below uses every repo seen in any weekly snapshot, which
approximates what a real-time watcher saw. Repos deleted within a week are
still missed.

| Signal | Fresh POD | Matched POD | Signals/month | Precision |
|---|---|---|---|---|
| PoC, any repo | 29.2% [25.8-32.8] | 47.8% | 215.1 | 1.96% [1.69-2.26] |
| PoC, no forks, not before publication | 26.1% [22.7-29.5] | 44.8% | 178.4 | 2.17% [1.86-2.53] |
| PoC, 2nd distinct owner | 17.9% [15.1-20.8] | 31.0% | 29.4 | 9.00% [7.35-10.42] |
| PoC, 3rd distinct owner | 11.4% [8.9-13.8] | 19.8% | 15.1 | 13.70% [11.08-16.33] |
| nuclei template | 14.9% [12.1-17.6] | 25.5% | 53.4 | 4.49% [3.67-5.23] |
| Metasploit module | 4.4% [2.8-5.9] | 7.7% | 9.0 | 13.41% [10.24-16.83] |
| EPSS >= 0.10 | 8.2% [6.1-10.6] | 14.6% | 443.4 | 0.44% [0.35-0.53] |
| EPSS >= 0.50 | 4.2% [2.8-5.8] | 7.4% | 103.2 | 0.98% [0.70-1.30] |

Matched POD restricts to fresh KEV CVEs that EPSS scored before listing.

Held-out periods, current snapshot, fresh POD by listing year:

| Signal | 2022-2023 | 2024 | 2025-2026 |
|---|---|---|---|
| PoC, any repo | 20.0% | 21.4% | 30.4% |
| PoC, 2nd distinct owner | 11.3% | 12.5% | 16.7% |
| EPSS >= 0.10 | 9.7% | 8.9% | 7.1% |

Precision by signal year, current snapshot: PoC any repo 3.2% to 3.6%, PoC 2nd
owner 9.9% to 12.6%, EPSS >= 0.10 0.15% to 0.81%.

## Lead time, deployable rule, and blind spots

Script: `rigor.py`. "2nd owner" is the second
distinct GitHub owner with a non-fork PoC repo created on or after NVD
publication, using every repo seen in the weekly history.

Lead time for fresh KEV CVEs warned at least one day early:

| Signal | n warned | Median lead | IQR | Share 7+ days early |
|---|---|---|---|---|
| PoC, 2nd owner | 115 | 8 days | 3-24 | 55.7% |
| PoC, any repo | 188 | 11.5 days | 4-36 | 66.0% |
| EPSS >= 0.10 | 53 | 13 days | 5-30 | 69.8% |

Deployable rule: alert when the 2nd owner appears while the CVE is at most 90
days old. The EPSS comparison applies the same age limit, without
model-switch days.

| Follow-up | 2nd owner alerts/month | Precision | EPSS >= 0.10 alerts/month | Precision |
|---|---|---|---|---|
| 90 days | 17.1 | 12.04% | 27.2 | 3.99% |
| 180 days | 15.5 | 15.14% | 27.3 | 4.62% |
| 365 days | 13.4 | 17.93% | 28.4 | 4.97% |

With the same age limit, EPSS precision rises from 0.44% to about 4% to 5%.
The 2nd-owner rule stays about 3.6x more precise at half the volume.

Fresh POD by freshness cutoff:

| CVE age at listing | n | 2nd owner | Any PoC | EPSS >= 0.10 |
|---|---|---|---|---|
| Up to 30 days | 534 | 13.7% | 23.4% | 4.7% |
| Up to 90 days | 643 | 17.9% | 29.2% | 8.2% |
| Up to 180 days | 721 | 20.5% | 31.9% | 10.7% |
| Up to 365 days | 808 | 23.1% | 34.4% | 14.4% |

Two kinds of fresh KEV entries. Vendor-disclosed zero-days are CVEs in the
Project Zero sheet or flagged `Exploited:Yes` by MSRC.

| Group | n | 2nd owner | Any PoC | EPSS >= 0.10 |
|---|---|---|---|---|
| Vendor-disclosed zero-days | 230 | 1.3% | 6.5% | 0.9% |
| All other fresh KEV CVEs | 413 | 27.1% | 41.9% | 12.3% |

Zero-days reach KEV the same day or the next day as the vendor flag, so no
public signal leads them. For the other fresh KEV CVEs, public exploit code
warns before listing in 41.9% of cases.

Early warning (any PoC, nuclei, or Metasploit at least one day before listing)
by attribute, fresh KEV CVEs:

| Attribute | Value | n | Warned |
|---|---|---|---|
| Vendor | Microsoft | 119 | 10.9% |
| Vendor | Apple | 45 | 2.2% |
| Vendor | Google | 38 | 13.2% |
| Vendor | Ivanti | 24 | 37.5% |
| Vendor | Fortinet | 19 | 36.8% |
| Vendor | Citrix | 15 | 40.0% |
| Vendor | VMware | 13 | 46.2% |
| Attack vector | Network | 492 | 38.2% |
| Attack vector | Local | 140 | 10.0% |
| CWE | CWE-416 use after free | 34 | 2.9% |
| CWE | CWE-843 type confusion | 21 | 4.8% |
| CWE | CWE-306 missing authentication | 24 | 54.2% |
| CWE | CWE-502 deserialization | 25 | 48.0% |
| Ransomware use | Known | 121 | 46.3% |
| Ransomware use | Unknown | 522 | 28.4% |

Edge and network appliances are not the blind spot. Public exploit code warns
for them most often. The blind spot is memory-corruption zero-days in
Apple, Microsoft, and Google products, which vendors disclose as exploited.

## Public discussion as a signal

Scripts: `hn_eval.py` for the tables below. `hn_fetch.py` downloads every Hacker News story and comment matching
"CVE" from the public Algolia API, 2021-04-14 to 2026-10-14. 2,009 days, 3,926
CVE mentions, 2,202 distinct CVEs. Eight days hit the 1,000-result cap.
`signals.py` loads the first mention per CVE as source `hn`.

| Population | n | HN before listing | Same day | After | Median lead |
|---|---|---|---|---|---|
| Fresh KEV CVEs | 643 | 9.2% | 4.4% | 18.4% | 5 days |
| Fresh, excluding vendor zero-days | 413 | 10.7% | 3.1% | 13.1% | 6 days |

Deployable rule (first HN mention while the CVE is at most 90 days old): 16.0
alerts per month at 8.69% precision.

HN and the 2nd-owner PoC rule catch different CVEs. Of 643 fresh KEV CVEs,
4.8% were caught by both, 13.1% by the PoC rule only, and 4.4% by HN only.

Equal alert budget, CVEs at most 90 days old, 365-day follow-up
(`export_viz.py`, `viz/budget.csv`). EPSS crossings on model-switch days are
left out of both its alerts and its fresh POD:

| Rule | Alerts/month | Precision | Fresh POD |
|---|---|---|---|
| 2nd-owner PoC or HN mention | 26.7 | 11.70% | 22.2% |
| EPSS >= 0.10 | 28.4 | 4.97% | 7.9% |

At the same alert volume, the two free public signals catch 2.8x as many fresh
KEV CVEs before listing, at 2.4x the precision.

## Ransomware use

Scripts: `ransomware_flips.py`, `ransomware_lag.py`. Scripts: `ransomware_flips.py` finds the flips; `ransomware_lag.py` reports
this section. Source: `knownRansomwareCampaignUse` in the KEV catalog, and its edit history in
`cisagov/kev-data`. That history starts 2025-01-27: 326 snapshots, one with
unparseable JSON. Flips are saved to `data/ransomware_flips.json`.

- 114 entries flipped from Unknown to Known between 2025-01-27 and
  2026-10-15. Lag from KEV listing to the flip: median 352 days, IQR 29 to
  1,040 days, maximum 1,771 days.
- Of 494 entries added after 2025-01-27, 52 are Known today. 49 of those 52
  flipped after listing, so the flag rarely exists when a CVE enters KEV. A
  50th flip, CVE-2025-6264, was removed from KEV eight days after listing.

Ransomware share for KEV listings 2022-01-01 to 2024-12-31, backfill
excluded. Recent listings are left out because the flag lags.

| Group | n | Ransomware Known |
|---|---|---|
| PoC on GitHub before KEV listing | 265 | 35.5% |
| No PoC before listing | 467 | 21.0% |
| Vendor-disclosed zero-day | 244 | 15.2% |
| Metasploit module exists today | 238 | 37.4% |

The Metasploit row uses current module existence, which is hindsight. A PoC
before listing raises the chance of later ransomware use by 1.7x. Vendor
share: Microsoft 34% (n=186), Oracle 32% (22), Cisco 22% (18), Adobe 11%
(35), Apache 11% (18), Apple 0% (54), Google 0% (29).

## Exploitable bugs without product mappings

Script: `nvd_enrich.py`. State of the NVD feeds downloaded 2026-10-15. "No
CPE" means no CPE match in any configuration, so CPE-based asset matching
cannot link the CVE to installed software.

| CVEs published 2025-01-01 to 2026-09-30 | n | No CPE | No NIST CVSS | No CVSS from any source | Deferred, awaiting, or received |
|---|---|---|---|---|---|
| All | 124,810 | 46.7% | 75.7% | 5.6% | 43.8% |
| Public PoC on GitHub | 4,304 | 41.5% | 78.1% | 0.8% | 40.8% |
| nuclei template | 1,037 | 39.6% | 71.2% | 0.5% | 39.2% |
| In KEV | 373 | 0.0% | 58.7% | 0.0% | 0.0% |

- NIST enriches every KEV entry with CPEs. It does not do so for CVEs with
  public exploit code: 41.5% of PoC'd CVEs from 2025 on have no CPE.
- 335 CVEs published since 2025 have PoC repos from 2 or more owners and no
  CPE today.
- CNA scores fill most CVSS gaps. The visibility gap is CPE, not severity.
- 55,911 CVEs published since 2024 carry status Deferred.

## Score changes after later-deleted exploit repos

Scripts: `fake_poc.py`; the bulk-owner test is in `rigor.py`. A CVE is "deleted-only" when every
PoC repo seen in the weekly history is gone from the current snapshot. Deleted
is not always fake.

- One account, Live-Hack-CVE, created placeholder repos for 4,385 CVEs from
  2022-12-22 to 2022-12-25. All were later deleted. In this analysis set
  (published from 2022, repo on or after publication) that is 1,508 CVEs,
  1,477 of them with no surviving PoC from anyone. EPSS rose 2x or more within 30 days for 4.7%
  of 2022 deleted-only CVEs, close to the no-PoC control rate of 1.8%.
- Outside that wave the picture is mixed. Share rising 2x or more within 30
  days, deleted-only against surviving: 24.7% and 27.2% in 2023 (n=73
  deleted-only), 4.9% and 14.7% in 2024 (n=122), 13.6% and 14.8% in 2025
  (n=118), 5.4% and 13.8% in 2026 (n=74). An earlier version reported only
  2023 and 2025 and called the reaction about equal; in the other two years
  EPSS reacted to deleted-only PoCs about a third as often.
- Deleted-only CVEs reached KEV within a year 0.3% of the time, against 3.5%
  for CVEs with a surviving PoC.
- The 2nd-owner rule resists bulk accounts. Dropping a repo when its owner
  made clean repos for 20 or more CVEs in the trailing 30 days (36 owners), a
  test that needs no hindsight,
  gives fresh POD 16.5% and precision 18.73%, against 17.9% and 17.93% with
  all owners.

## Ranking skill through the 2026 surge

Script: `calibration.py`. On the first day of each month, every scored CVE
not yet in KEV, scored with that day's EPSS. Outcome: KEV listing in the next
30 days.

| Year | Average CVEs scored | KEV listings | Recall, top 1% | Recall, top 5% | Recall, EPSS >= 0.10 | Precision, EPSS >= 0.10 |
|---|---|---|---|---|---|---|
| 2023 | 205,180 | 97 | 14.4% | 27.8% | 27.8% | 0.020% |
| 2024 | 246,013 | 89 | 13.5% | 33.7% | 34.8% | 0.023% |
| 2025 | 285,286 | 139 | 15.1% | 29.5% | 35.3% | 0.022% |
| 2026 | 333,041 | 126 | 11.1% | 31.7% | 34.9% | 0.025% |

Ranking skill held steady while scored volume grew 62% from 2023 to 2026.
Top-1% recall drifted from about 14% to 11%.

## Validation of the likely-exploited metric

Script: `lev.py`. LEV and LEV2 per NIST CSWP 41, computed from all scores on
or before 2025-10-14.

- LEV and LEV2 agree closely: sums of 85,035 and 83,152, and matching band
  behavior.
- Coverage of KEV entries listed by the cutoff: 95.4% at LEV >= 0.1, 85.1%
  at 0.5, 72.9% at 0.9. Scores after listing count toward LEV, so the KEV
  echo inflates coverage.
- The sum of LEV implies about 85,000 exploited CVEs against 1,440 KEV
  entries.

CVEs not in KEV at the cutoff, by LEV band, share listed in KEV within the
next year:

| LEV band | n | Later in KEV |
|---|---|---|
| 0 to 0.01 | 51,290 | 0.035% |
| 0.01 to 0.1 | 66,610 | 0.021% |
| 0.1 to 0.5 | 132,015 | 0.005% |
| 0.5 to 0.9 | 32,885 | 0.027% |
| 0.9 to 0.99 | 9,646 | 0.062% |
| 0.99 and up | 16,704 | 0.174% |

LEV does not rank future KEV additions in order. The lowest band beats the
middle bands, and the top band reaches 0.17%.

## Exploitation labels from vulnrichment

Script: `ssvc_eval.py`. Source: `data/sources/ssvc_history.csv`, built from the cisagov/vulnrichment
git history (12,588 commits, all 198,429 CVE files). Fresh KEV listings from
2024-06-01, n=409.

| Label | Before listing | Same day | Median lead |
|---|---|---|---|
| Exploitation: active | 1.0% | 80.7% | 2.5 days |
| Exploitation: poc | 11.7% | 2.7% | 11.5 days |

- "active" mirrors KEV. Only 2 CVEs carry it without a KEV entry.
- As a deployable alert, "poc" on CVEs at most 90 days old fires about 876
  times per month at 0.30% precision (365-day follow-up, signals to
  2025-10-14). An earlier one-off query gave 879.
- Same window: 2nd-owner PoC rule 19.8% POD, SSVC "poc" 11.7%, either 25.2%.

## Predicting ransomware use at listing

Script: `ransomware_model.py`. Logistic regression in numpy on features known
on the KEV listing day. Train: listings 2022-2023 (n=546, 27.1% tagged).
Test: listings 2024 (n=186, 23.7% tagged). Label: ransomware flag as of
2026-10-15.

- Test AUC 0.621 for the model, 0.578 for "PoC before listing" alone.
- The model's top 20% of 2024 listings (n=38) were 36.8% tagged, 1.6x the
  base rate, and held 31.8% of tagged entries.
- Largest weights: consumer or mobile vendor -1.58, PoC before listing
  +0.43, CVE age -0.29.
- `data/sources/stopransomware.csv` lists 25 #StopRansomware advisories
  (2022-06-30 to 2026-08-10) naming 48 CVEs. 11 advisories name no CVE. The 28
  advisory CVEs among these listings sit at a median model percentile of 67%.
  Build script: `stopransomware_build.py`.

Listing-day public features predict ransomware use only weakly. The strongest
single fact is the vendor: crews do not use consumer and mobile bugs.

## Hour-level GitHub events

Script: `gh_engagement.py`. Source: GH Archive through the public ClickHouse
playground, built by `gharchive_build.py` into `data/sources/gharchive/`. The playground holds
clean repository-creation events from 2023-01-13 to 2024-06-03 only, then a
gap to about 2025-09, then a format change in 2025-11. Analysis uses the clean
window. Check: the first CVE-2024-3400 repo appears at 2024-04-12 16:30:36 UTC.

- PoC-in-GitHub creation dates match GitHub's own events: for 1,590 CVEs in
  both, 96.3% have the PoC-in-GitHub date on or before the GitHub date and
  97.1% are no more than one day later. 197 of 1,787 CVEs with CVE-named repos never
  appear in PoC-in-GitHub.
- Hour-level ordering against KEV cannot be tested. Only 23 fresh KEV entries
  in the window have a repo within 3 days of listing, and KEV publishes no
  listing time.

Engagement against authorship, CVEs at most 90 days old, fresh KEV listings
2023-02-01 to 2024-06-03 (n=153). Star and fork counts use only events up to
each day.

| Rule | Fresh POD | Alerts/month | Precision, KEV within 365 days |
|---|---|---|---|
| PoC, 2nd distinct owner | 12.4% | 10.2 | 20.59% |
| Stars plus forks >= 5 | 13.1% | 19.9 | 12.05% |
| Stars plus forks >= 20 | 9.2% | 9.7 | 19.25% |
| Stars plus forks >= 50 | 4.6% | 5.9 | 19.19% |
| Stars plus forks >= 100 | 3.3% | 3.3 | 27.27% |

The original one-off query gave alert volumes 0.1 to 0.2 higher and 19.38%
for the >= 20 row; `gh_engagement.py` counts signals from 2023-01-13.

At a matched volume of about 10 alerts per month, independent authorship
matches or beats engagement.

## Signals before observed attacks

Script: `honeypot.py`. Ground truth: Shadowserver honeypot "exploited"
sightings from CIRCL vulnerability-lookup, built by `circl_build.py` into
`data/sources/circl_sightings.csv` (644,019 sightings, bulk dump plus API
top-up to 2026-10-15). Honeypot coverage starts 2024-10-24. Honeypots see only
network-reachable, mass-exploited bugs.

- Shadowserver honeypots recorded exploitation of 982 CVEs. 689 of them are
  not in KEV.
- 205 CVEs published from 2024-11-01 have a honeypot sighting, so the first
  sighting is the first observed attack. 69 of them are in KEV. Median time
  from publication to first attack: 102 days.

Which signal came first, for those 205 CVEs:

| Signal | Before first attack | Same day | After | Never | Median lead |
|---|---|---|---|---|---|
| KEV listing | 22.4% | 1.0% | 10.2% | 66.3% | 28 days |
| EPSS >= 0.10 | 50.2% | 2.4% | 19.0% | 28.3% | 73 days |
| PoC, any repo | 45.9% | 1.0% | 3.9% | 49.3% | 75.5 days |
| PoC, 2nd owner | 28.8% | 2.0% | 5.9% | 63.4% | 49 days |
| nuclei template | 69.3% | 1.5% | 7.3% | 22.0% | 75 days |
| Hacker News | 10.2% | 0.5% | 3.9% | 85.4% | 60 days |
| Bluesky mention | 94.1% | 0.0% | 3.4% | 2.4% | 97 days |
| Mastodon mention | 59.0% | 0.5% | 1.0% | 39.5% | 70 days |
| Telegram mention | 76.1% | 0.0% | 2.9% | 21.0% | 90.5 days |
| SSVC "poc" | 44.4% | 0.5% | 2.9% | 52.2% | 102 days |
| nuclei or any PoC | 79.0% | 1.0% | 3.4% | 16.6% | 88.5 days |

Precision for signals from 2024-11-01 to 2026-04-14 on CVEs at most 90 days
old. Hit = KEV listing or honeypot attack within 180 days.

| Signal | Alerts/month | Precision, KEV only | Precision, KEV or honeypot |
|---|---|---|---|
| nuclei template | 24.2 | 9.74% | 21.85% |
| PoC, 2nd owner | 22.2 | 12.95% | 16.32% |
| PoC, 2nd owner or nuclei | 40.9 | 9.70% | 17.02% |
| EPSS >= 0.10 | 36.6 | 3.46% | 8.02% |
| Hacker News | 18.0 | 5.77% | 7.05% |
| PoC, any repo | 124.2 | 3.71% | 4.68% |
| Bluesky mention | 1,922.0 | 0.51% | 0.69% |
| SSVC "poc" | 1,024.0 | 0.17% | 0.37% |
| nuclei or any PoC | 138.0 | 3.75% | 6.01% |

- Read the timing columns as "before the first tagged sighting", not before
  the first attack. See the next section.
- EPSS at 0.10 comes before the first sighting far more often (50.2%) than it
  comes before KEV listing.
- A nuclei template comes first most often: 69.3% before the first sighting,
  median 75 days, 21.85% precision at 24 alerts per month.
- Bluesky and Telegram mention almost every CVE early. High recall, no
  precision.

Honeypot-exploited CVEs missing from KEV, by first CPE vendor: no CPE 81 of
82, Apache 20 of 40, TOTOLINK 13 of 13, D-Link 13 of 26, Cisco 9 of 19, Citrix
9 of 19, Wavlink 7 of 7, Atlassian 6 of 16, Oracle 6 of 14, Netgear 5 of 8.
Consumer routers and CVEs without a CPE are the largest gaps.

## Honeypot sightings follow detection rules

Script: `detection_lag.py`. Shadowserver's dashboard says incoming attacks are
tagged with a CVE when detection rules are added, and that tags do not apply
retroactively. A first sighting is therefore the later of the first attack and
the rule date. Same 205 CVEs as above.

- KEV-listed study CVEs (n=69): CISA confirmed exploitation before the first
  sighting for 66.7%, a median 28 days earlier, IQR 5 to 74 days.
- Median days from publication: public exploit 3.5, KEV 13, first sighting
  102.
- Same-day batches: 39.0% of the 887 CVEs first sighted after 2024-10-31 came
  on days with 5 or more new CVEs. Of 345 such batch CVEs, 246 were published
  before 2024, which points to rule releases, not attack waves. 23.4% of the
  205 study CVEs were first sighted on a batch day.
- Public exploit code (PoC, nuclei, Metasploit or Exploit-DB) came before the
  first sighting for 80.5%; 16.1% never had one.
- Sightings do not cluster right after the exploit: 9.6% within 7 days, 49.7%
  after 90 days. Median nuclei-to-sighting gap 74 days, 12.4% within 14 days.
  So rules are not simply written and matched on the day a PoC appears.

The lead times in the race table are upper bounds. Whether a CVE was sighted
at all is a cleaner outcome than when, but it is still biased toward CVEs
Shadowserver knows how to detect, which favors exploit-code signals.
Research scanners running a fresh nuclei template could also produce matching
traffic; this data cannot separate them from attackers.

## Combined rules

Script: `robustness.py`. Combined rules did not help. Requiring EPSS >= 0.01 on the PoC day cut fresh
POD to 3.4% and precision to 2.93%. Taking the earlier of PoC or EPSS >= 0.10
gave 26.9% POD at 893 signals per month and 0.54% precision.

## Time to listing with censoring

Script: `survival.py`. Warnings are fresh-CVE signals from 2022-01-01 to
2026-10-14: CVE at most 90 days old and not yet in KEV. A warning with no
listing by 2026-10-14 is censored there, so recent warnings are not counted
as misses. Values are the Kaplan-Meier share listed in KEV by each day.

| Signal | Warnings | Listed | 30 days | 90 days | 180 days | 365 days | 730 days |
|---|---|---|---|---|---|---|---|
| PoC, 2nd distinct owner | 1,068 | 174 | 9.34% | 11.70% | 14.93% | 17.55% | 17.90% |
| nuclei template | 1,491 | 138 | 5.07% | 6.78% | 8.03% | 9.62% | 9.94% |
| EPSS >= 0.50 | 429 | 42 | 4.90% | 7.01% | 8.69% | 9.94% | 9.94% |
| EPSS >= 0.10 | 1,520 | 87 | 2.76% | 3.96% | 4.79% | 5.66% | 5.86% |
| PoC, any repo | 6,921 | 262 | 1.93% | 2.64% | 3.28% | 4.00% | 4.21% |

EPSS rows exclude model-switch days.

- Censoring changes little. The 365-day value for the 2nd-owner rule,
  17.55%, matches the 17.93% precision from `rigor.py`, which used only
  signals with a full year of follow-up.
- Most listings that happen, happen fast. Half of the 2nd-owner rule's
  one-year listings come within 30 days, and the curves are flat after a
  year. A fresh-CVE warning not listed within a year almost never is.

## Rate of EPSS change

Script: `velocity.py`. PLAN question 7. The velocity rule fires the first day
a score is at least R times its value 7 days earlier and at least a floor F.
The CVE must be at most 90 days old, and no model switch may fall inside the
7 days. The level rule is the first day at EPSS >= 0.10 under the same limits.
The grid was tuned on signals from 2022 to 2024. The chosen setting was then
tested once on signals from 2025-01-01 to 2025-10-14. Precision means KEV
within 365 days; POD covers fresh KEV listings in the same window.

- In training no velocity setting matched the level rule. At or below the
  level rule's 34.2 alerts per month, the best velocity POD was 7.4%
  (R = 10, F = 0.005), against 9.4% for the level rule.
- Test results:

| Rule | Alerts/month | Precision | Fresh POD, n=154 | Median lead |
|---|---|---|---|---|
| EPSS >= 0.10 | 57.6 | 3.51% | 8.4% | 14 days |
| Velocity, 10x and >= 0.005 | 83.1 | 2.18% | 9.7% | 17 days |
| Either | 105.7 | 2.42% | 11.7% | 15.5 days |

- The velocity rule's volume grew 3.2x from training to test, and its POD
  edge is 2 CVEs. Of 10 test CVEs that both rules warned on, velocity fired
  first for 3, the same day for 2 and later for 5.
- Answer: no. The rate of EPSS change does not warn earlier than the level
  at a matched alert budget.

## EPSS v5 and fresh CVEs

Script: `epss_v5.py`. Prompted by the live watch's quiet EPSS arm. The
v2026.06.15 model, switched in on 2026-06-15, is probably the EPSS v5 that
Empirical Security announced on 2026-05-13.

- The switch cut CVEs at or above 0.10 from 23,069 to 17,041 and at or
  above 0.50 from 7,193 to 4,249. Both counts have barely moved since:
  17,306 and 4,329 on 2026-10-14, while scored CVEs grew from 340,247 to
  388,997.
- It raised the floor. A new CVE's median score at age 14 days went from
  about 0.00035 under v2025.03.14 to about 0.0026.
- Fresh CVEs (at most 90 days old) at or above 0.10 held at 66 to 80 a day
  through 2026-08-15, then fell to 41 on 2026-09-15 and 26 on 2026-10-14,
  while fresh scored CVEs doubled from 19,383 to 40,199.
- It reacts less to public exploit code. Of fresh CVEs that got their first
  nuclei template, the share at or above 0.10 two weeks later was 25% to 60%
  each month from 2025-06 to 2026-05. Under v5 it was 40% in 2026-06 (n=10),
  32% in 2026-07 (n=34), 17% in 2026-08 (n=72) and 6% in 2026-09 (n=48). The
  median score two weeks after a template fell from 0.04 to 0.16 to about
  0.02.

Feed or model? The exploit-code feed is not stalled:

- Scores still move. Under v5 about 1% of fresh CVEs change score from one
  day to the next, against 3% to 6% under v2025.03.14. Older CVEs change at
  about 1% under both, so v5 makes fresh scores stickier from the switch
  day on.
- Every fresh CVE that got a nuclei template still moved by day +14, and
  94% to 100% rose by half or more in each month from 2026-07 to 2026-09.
  The input arrives. What shrank is the size of the jump: v5 starts fresh
  CVEs about ten times higher and lifts them about four times, where the
  old model lifted them about a hundred times.
- For CVEs published after the switch, first crossings of 0.10 within 90
  days fell from 32 in 2026-07 to 24 in 2026-08 and 17 in 2026-09, while new
  CVEs grew from 9,919 to 15,074 a month. At 0.05 it was 41, 47 and 27,
  roughly the old model's volume at 0.10.

So the jump after exploit code is smaller under v5, and it kept shrinking
from July to September with no change to the model version string. A fixed
model gives a smaller response to the same input only if other inputs
changed, and this data doesn't show which. A fixed 0.10 threshold carried
over from the old model fires less under v5. The live watch keeps 0.10
because it was pre-registered. Whether the lower scores are right is what
it tests.

## Where the rule works

Script: `vendor_rule.py`. The live-watch rule (first nuclei template or
first 2nd-owner PoC) over the `honeypot.py` window: signals from 2024-11-01
to 2026-04-14, CVE at most 90 days old, outcome KEV or honeypot sighting
within 180 days. 689 alerts, 39.6 a month, 17.4% precision.

| Split | Alerts | Precision |
|---|---|---|
| First signal a nuclei template | 349 | 21.8% |
| First signal a 2nd-owner PoC | 340 | 12.9% |
| CPE in NVD | 467 | 21.8% |
| No CPE in NVD | 222 | 8.1% |
| CVSS 3.1 9 to 10 | 268 | 25.0% |
| CVSS 3.1 7 to 8.9 | 232 | 14.7% |
| CVSS 3.1 under 7 | 145 | 7.6% |
| XSS, CWE-79 | 49 | 4.1% |
| Missing authentication, CWE-306 | 20 | 40.0% |

- CVSS 9 to 10 held in both halves of the window: 27.5% before 2025-08-01
  and 23.0% after.
- Dropping alerts with CVSS under 7 or CWE-79 keeps 524 of 689 alerts and
  107 of 120 hits: about 30 a month at 20.4%. That filter was picked after
  seeing these numbers, so treat it as a lead for the next test, not a
  result. The live watch keeps the pre-registered rule.
- No vendor has enough alerts to rank. Microsoft has the most with a CPE,
  20.

## KEV stability and time to KEV

Script: `kev_stability.py`. History covers 326 snapshots from 2025-01-27.

- KEV barely changes after the fact: 4 `dateAdded` rewrites, 4 removals and
  1 re-add. Every rewrite moved the date earlier, by 1 day in three cases and
  14 days for CVE-2010-0249. Earlier history is not available, so this says
  nothing about 2021 to 2024.

Days from NVD publication to KEV listing, by publication year, backfill
excluded:

| Published | n | Median days | Within 7 days | Within 30 days |
|---|---|---|---|---|
| 2021 | 100 | 380.5 | 6.0% | 6.0% |
| 2022 | 123 | 36 | 41.5% | 49.6% |
| 2023 | 166 | 6 | 52.4% | 64.5% |
| 2024 | 160 | 11 | 48.8% | 59.4% |
| 2025 | 197 | 8 | 49.2% | 64.0% |
| 2026 | 185 | 4 | 60.0% | 80.0% |

The 2026 row is right-censored: CVEs published this year can only show fast
listings so far. Since 2023, about half of KEV entries are listed within a
week of publication, which leaves little room for any early-warning signal.

## Live watch

Script: `early_watch.py`. Status: `watch/status.md`. Alert ledger:
`watch/alerts.csv`. Pre-registered on 2026-10-16, before the first run. The
rule, arms, outcome and baselines below do not change during the run,
except through the dated amendment at the end of this section.

- Run window: signals dated 2026-10-16 to 2027-01-13 (90 days). Final
  scoring on 2027-07-12, when the last alert's 180-day follow-up ends.
- Rule arm: alert on the first nuclei template or the first 2nd-owner PoC
  repo for a CVE, whichever comes first. The CVE must be at most 90 days past
  NVD publication on the signal day, not in KEV, and not yet sighted by
  Shadowserver honeypots. A CVE whose first signal falls before the start
  date never alerts.
- EPSS arm, for comparison: the first day EPSS reaches 0.10, with the same
  age and status limits. A day whose model version differs from the day
  before is a model-switch day and raises no EPSS alerts.
- Outcome: KEV listing or a Shadowserver honeypot "exploited" sighting
  after the signal day and within 180 days. KEV-only precision is reported
  too.
- Signal dates come from the data, not from when a run noticed them:
  nuclei's first-parent commit time, and GitHub repo creation dates from
  PoC-in-GitHub. Each run also records the day it found the alert.
- Once recorded, an alert stays in the ledger even if later data moves its
  signal date.
- Repos count once seen, even if deleted later, as in `robustness.py`. Repos
  created and deleted between two runs are missed.
- `watch/products.txt` is optional. It only filters a private view
  (`watch/mine.md`, not in git) and never changes which alerts count.

Expected from the study (`honeypot.py`, signals 2024-11-01 to 2026-04-14):

| Arm | Alerts/month | Precision, KEV only | Precision, KEV or honeypot |
|---|---|---|---|
| Rule: 2nd-owner PoC or nuclei | 40.9 | 9.70% | 17.02% |
| EPSS >= 0.10 | 36.6 | 3.46% | 8.02% |

The rule passes if its KEV-or-honeypot precision beats the EPSS arm's at a
similar alert volume. Honeypot sighting dates are rule-gated (see "Honeypot
sightings follow detection rules"), so a hit only means the CVE was tagged
within 180 days.

Follow-up row, added on 2026-10-16 after the first live run and before any
outcome was known: rule alerts whose CVE has a CVSS 3.1 score of 7 or more
(or none) and a CWE other than CWE-79, from "Where the rule works". It is
scored the same way, using NVD's CVSS and CWE at scoring time, as the
backtest did. Study baseline: 30.1 alerts a month at 20.3%
(`vendor_rule.py`). It is a second test of a filter chosen from the
backtest, not part of the pre-registered pass condition.

Pre-run check on 2026-10-16, before any scoring. Replaying the watch code
over signals from 2026-09-15 to 2026-10-14, limited to CVEs published from
2026-07-08, gives 87 rule alerts and 2 EPSS alerts. The same queries on
`data/kev.duckdb` give the same counts. The rule's volume is about twice the
study baseline, in line with the 2026 CVE surge. Fresh-CVE EPSS crossings of
0.10, from `cve_cross`, ran 20 to 47 a month from 2025-06 to 2026-07, then
fell to 17 in 2026-09 and 1 in the first half of 2026-10. The EPSS arm may
fire far below its baseline. See "EPSS v5 and fresh CVEs".

### Amendment, 2026-10-16, before any outcome

Everything above stays as written. This amendment was committed on the
first day of the run, while every alert was still pending, so no outcome
could have shaped it. Order of events that day: the pre-registration commit
at 00:32 CDT, the first run at about 00:33, the follow-up CVSS row in the
afternoon, and this amendment in the evening.

Why: the pass condition asks for "a similar alert volume", but the pre-run
check found 87 rule alerts against 2 EPSS alerts in a month. Under EPSS v5,
the 0.10 arm can't reach a similar volume, so the original condition has no
verdict. Separately, the write-up leads with "2nd-owner PoC or Hacker
News", which the original arms didn't test.

Added arms, alerted and scored exactly like the original two:

- `poc_or_hn`: the first 2nd-owner PoC repo or Hacker News mention. Hacker
  News comes from the Algolia API, as in `hn_fetch.py`. Study baseline: 36.1
  alerts a month at 11.32% KEV or honeypot (`honeypot.py`).
- `epss_0.05`, `epss_0.03` and `epss_0.02`: first EPSS crossing of each
  threshold, skipping model-switch days. No study baseline, because v5
  scores on a different scale from the models in the study window.

Pass condition, replacing "at a similar alert volume": at the end of the
run window, take the EPSS arm (0.10, 0.05, 0.03 or 0.02) whose alert count
is closest to the rule's, with a tie going to the higher threshold. The
rule passes if its KEV-or-honeypot precision beats that arm's. Both are
reported with 95% Wilson intervals, and the write-up says whether the
intervals overlap. `poc_or_hn` is judged the same way against the EPSS arm
closest to its own volume, as a second result.

Baseline correction: the EPSS arm skips model-switch days, but the 36.6 a
month at 8.02% above didn't. With switch days skipped, `honeypot.py` gives
32.1 a month at 7.72%, and `watch/status.md` shows that.

Recalibration storms: EPSS sometimes lifts many CVEs at once with no
change of model version. On 2026-08-23, 1,921 CVEs first crossed 0.02 and
132 first crossed 0.10. A day like that inside the run would swell the low
thresholds and could decide which arm is closest. So a day whose first
crossings of a threshold exceed a fixed cap raises no alerts at that
threshold, as with model-switch days. The caps are ten times the median
daily first crossings from 2026-07-08 to 2026-10-15 in
`watch/state/epss_cross.csv`: 30 at 0.10, 50 at 0.05, 90 at 0.03 and 130 at
0.02. Over that span they catch 2026-08-23 at every threshold, 2026-07-24
at every threshold, 2026-08-24 at 0.10 and 0.05, and 2026-09-24 at
0.03 and 0.02. `watch/status.md` also names the EPSS arm closest to
`poc_or_hn`.

### Display fix, 2026-12-13

This changes how `watch/status.md` prints one column and nothing else. The
alerts, hits, outcome and pass condition stay as written above.

The "Matured" column used to count every alert with a known result, and a
hit is known the day it lands. So it counted only the early hits, and
"Precision, matured" showed 100% for every arm. An alert now counts as
matured only once its 180-day follow-up has passed, the same cut the
scoring uses before it calls an alert a miss. A hit that lands sooner stays
in "Hits so far". The first alerts, signaled on 2026-10-16, mature after
their follow-up ends on 2027-04-14. Until then the column shows 0 and the
precision shows "n/a".

## Dates in UTC, 2026-12-13

Every script now opens the database with its time zone set to UTC. Before
this, DuckDB cut timestamps into dates in the time zone of the machine that
ran the scripts, which was US Central. Someone in another time zone would
have gotten slightly different numbers, and the live watch already uses
UTC.

The numbers in this log are from the UTC run. What moved:

- Signals with a timestamp, such as Hacker News, nuclei templates and
  honeypot sightings, shift by up to a day near midnight. Most results
  moved by a few tenths of a point. For example, the 2nd-owner PoC or
  Hacker News rule went from 22.6% to 22.2% fresh POD and from 11.83% to
  11.70% precision.
- The largest moves are in the honeypot race table, where a one-day shift
  changes "before" to "same day". nuclei before the first sighting went
  from 66.8% to 69.3%.
- Numbers built only on EPSS dates did not move, because those dates come
  from date strings, not timestamps.
- Bootstrap intervals in `robustness.py` vary slightly between runs. The
  nuclei row now shows the UTC run's interval.
- The expected values in `early_watch.py` now match the UTC run. The pass
  condition and the arms are unchanged.

## Sharper rule search, 2026-12-15

Script: `sharper_rule.py`. Private, not part of the live-watch verdict. The
live rule fires about 215 times a month, so this looked for a cut at 20 to
40 a month with a much higher hit rate. Data: the live-watch state, so only
CVEs published from 2026-07-08. Dev window: signals 2026-07-08 to
2026-10-15. Holdout: 2026-10-17 to 2026-12-14. Hit: KEV or honeypot within
60 days, capped at 2026-12-15, so the holdout is immature.

| Rule | Dev: a month, hits | Holdout: a month, hits |
|---|---|---|
| Live rule | 67.9, 15 of 223 (6.7%) | 216.7, 10 of 420 (2.4%) |
| CPE in NVD today | 21.0, 15 of 69 (21.7%) | 34.1, 9 of 66 (13.6%) |
| CPE in NVD on the alert day | no snapshots | 21.7, 3 of 42 (7.1%) |
| CNA vendor, 3+ earlier KEV | 17.4, 10 of 57 (17.5%) | 37.1, 3 of 72 (4.2%) |
| Template vendor, 3+ earlier KEV | 5.2, 8 of 17 (47.1%) | 5.7, 4 of 11 (36.4%) |

- No rule reached 20 to 40 a month at well above one hit in five using
  only what was known on the alert day.
- The CPE filter is mostly look-ahead. NVD adds CPEs after the fact, often
  after KEV listing. With CPEs as of the alert day, the holdout rate falls
  from 13.6% to 7.1%. The study's "CPE in NVD" split under "Where the rule
  works" (21.5% against 8.1%) used CPEs at scoring time, so it's likely
  inflated the same way. CVSS and CWE there were also read at scoring time.
- The sharpest cut: the nuclei template's vendor field names a vendor with
  3 or more earlier KEV entries. 12 of 28 across both windows, 43% (95%
  Wilson 27% to 61%), at about 5 a month. Too few alerts to call it a
  result. It only sees CVEs that have a nuclei template.
- The CNA's own vendor list, which covers PoC-only CVEs too, didn't help.
- The live rule's 60-day hit rate in 2026 (6.7% dev) is well below the
  study's 180-day 17%.

### Widening the template-vendor rule, 2026-12-15

Same script, windows and 60-day hits. Add-ons use only alert-day data:
EPSS from the watch's first-crossing dates, the first PoC repo's creation
date, and the CNA's own cvelistV5 record (product, title, CVSS vector).
"Edge product" is a keyword match for VPN, firewall, gateway, file
transfer, load balancer and similar products. CNA records can be edited
after publication, so those two add-ons carry a small look-ahead risk.

| Rule | Dev: a month, hits | Holdout: a month, hits |
|---|---|---|
| Template vendor, 3+ KEV | 5.2, 8 of 17 | 5.7, 4 of 11 |
| OR EPSS 0.10 | 5.8, 9 of 19 | 9.8, 5 of 19 |
| OR EPSS 0.05 | 6.4, 9 of 21 | 13.4, 5 of 26 |
| OR EPSS 0.02 | 9.1, 10 of 30 | 21.7, 5 of 42 |
| OR edge product | 8.2, 9 of 27 | 13.4, 5 of 26 |
| OR PoC within 7 days | 37.4, 13 of 123 | 115.1, 8 of 223 |
| OR network, no auth | 46.9, 15 of 154 | 145.5, 9 of 282 |
| CNA vendor AND EPSS 0.02 | 1.5, 2 of 5 | 7.7, 1 of 15 |
| CNA vendor AND PoC within 14 days | 11.9, 9 of 39 | 29.4, 3 of 57 |
| CNA vendor AND network, no auth | 6.4, 9 of 21 | 21.2, 3 of 41 |

- Every add-on that adds real volume drops the hit rate to the live
  rule's level in the holdout. None reaches 20 to 40 a month at well above
  one in five.
- The best widening is "OR EPSS 0.10": 14 of 38 across both windows (37%)
  at 6 to 10 a month. "OR edge product" gives 14 of 53 (26%) at 8 to 13.
- The CNA-vendor AND filters looked good in dev and failed in the holdout.
