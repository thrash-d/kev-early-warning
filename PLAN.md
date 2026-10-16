# KEV early warning: research plan

This project measures whether EPSS scores warn of exploitation before CISA adds a
CVE to the Known Exploited Vulnerabilities (KEV) catalog, using the full daily
EPSS archive.

## Prior work

| Source | What it measured | Gap |
|---|---|---|
| Barracuda, "The KEV gap" (2026-07-24) | KEV additions since 2023 at one threshold (0.10). EPSS crossed first in 19% of cases. | Mean lead time only. No threshold sweep, no false-alarm rate. |
| ThreatLens, arXiv 2608.22306 (2026-08) | Weekly top-k recall of future KEV CVEs, 2021 to 2026. EPSS alone: 11% to 27%. | Rankings only. No score thresholds. |
| Nucleus, "EPSS Score Is Predictive, but Late" (2026-05-12) | 22 CVEs. Post-listing EPSS move is 121x the pre-listing move. | Small sample. |
| NIST CSWP 41, LEV (2025-05-19) | KEV completeness from EPSS history. | Not a lead-time study. |

No published study backtests lead time over the full daily archive, sweeps
thresholds against false alarms, and splits results by model version.

Novelty review, 2026-10-15, for each finding in `FINDINGS.md`:

| Finding | Status | Closest prior work |
|---|---|---|
| 2nd independent PoC owner as an early-warning rule | Partial | Akhoundali, Rietveld, Gadyatskaya, "GPM", arXiv 2609.31004 (2026-09): counts unique GitHub users including stars and forks, F1 about 0.51 against KEV. The authors' abstract says GPM was integrated into EPSS v5; EPSS's v5 announcement does not name it. No lead time, alert volume, or fresh-CVE precision. |
| Replaying deleted PoC repos | Partial | Robin, Leiden MSc thesis (2026-02): tracks disappearing PoC repos in 2024, no KEV link. |
| Hacker News mentions as a signal | No prior found | Sabottke et al., USENIX Security 2015 (Twitter). TIBlender, arXiv 2606.04580, not read in full. |
| Current-score inflation | Published | Paul, IEEE DataPort, DOI 10.21227/bhhs-0994 (2026-06): queue inflation 2.3x to 53.2x. Our recall figure is a replication on a different metric. |
| Post-listing jump starts with v2023 | Partial | Nucleus "predictive but late" (2026-05); EPSS v3 paper, arXiv 2302.14172. The v2022 contrast is new. |
| Model-switch threshold storms | No prior found | Empirical Security v4 announcement has no shift statistics. |
| Zero-day vs other split | Partial | VulnCheck State of Exploitation 2026. |
| MSRC and Project Zero to KEV lag | No prior found | Anecdotes only. |
| Ransomware flag lag and PoC link | Partial | GreyNoise (2026-02): 59 silent flips in 2025, range 1 to 1,353 days, no median, no PoC link. |
| Time to first PoC by year | Partial | Tenable (2025-10): pooled 2024-2025 average, no trend. |

Other works to cite: runZero KEVology (Beardsley, 2026-02), Barracuda (2026-07),
ThreatLens arXiv 2608.22306, NIST CSWP 41, Mandiant time-to-exploit (2024-10),
GTIG AI-era exploitation trends (2026-10), Leiden fake-PoC study arXiv
2210.08374.

## Data

All sources are public and need no credentials.

| Source | Location | Coverage |
|---|---|---|
| EPSS daily scores | `data/epss/` | 2021-04-14 to 2026-10-14, 2,001 files. Nine days are missing from the upstream archive. |
| KEV catalog | `data/kev.json`, `data/kev.csv` | 1,746 entries as of 2026-10-15. |
| KEV change history | `data/kev-data/` (clone of `cisagov/kev-data`) | 463 commits. |
| NVD CVE records | `data/nvd/` | Yearly feeds, 2002 to 2026. |

## Research questions

1. Lead time: for each KEV CVE, how many days before listing did EPSS first
   cross a threshold? Report the distribution, not the mean.
1. Alert economics: for each threshold and percentile, what share of future
   KEV CVEs gets a warning, with what median lead time, at what false-alarm rate
   per month?
1. Model eras: do newer EPSS models warn earlier, or only confirm faster?
   Model switch days give paired scores for the same CVE.
1. Circularity: EPSS v3 uses KEV membership as an input feature. An event
   study of EPSS from 60 days before to 60 days after listing separates
   pre-listing signal from the post-listing echo.
1. Blind spots: which KEV CVEs never crossed any threshold before listing?
   Break down by vendor, product, CWE, and attack vector.
1. Ground-truth stability: how often does the KEV catalog rewrite dates,
   flip the ransomware flag, or remove entries?
1. Velocity signal: does the rate of EPSS change warn earlier than the
   level? Tune on 2022 to 2024 and test on 2025 to 2026.
1. Time to KEV: days from NVD publication to KEV listing, by year,
   including old CVEs that return to use.

## Methods

- Load all EPSS files into one Parquet table with DuckDB: date, CVE, score,
  percentile, model version.
- Measure time from threshold crossing to listing with survival analysis
  (Kaplan-Meier), so CVEs not yet in KEV count as censored, not as false
  alarms.
- Use an event study for question 4.
- Use precision and recall under fixed alert budgets for question 2.
- Use a temporal holdout and bootstrap confidence intervals for any new claim.

## Exclusions and traps

- Exclude KEV backfill batches: 287 entries on 2021-11-03, 95 on 2022-03-03,
  66 on 2022-03-25, and 35 on 2022-06-08.
- Treat CVEs published before 2021-04-14 as left-censored.
- Treat score jumps on model switch days as artifacts.
- Treat the KEV listing date as the date CISA confirmed exploitation, not the
  date exploitation began.

## Model eras

| Era | First day | Label source |
|---|---|---|
| v1 | 2021-04-14 | Inferred from date. Files have no model header. |
| v2022.01.01 | 2022-02-04 | File header. |
| v2023.03.01 | 2023-03-07 | File header. |
| v2025.03.14 | 2025-03-17 | File header. |
| v2026.06.15 | 2026-06-15 | File header. |

## Phases

1. Ingest and sanity checks.
1. Replicate the Barracuda 19% figure. Build the event-study chart.
1. Lead time, threshold sweep, and survival analysis (questions 1 to 3).
1. Blind spots, KEV stability, and time to KEV (questions 5, 6, and 8).
1. Velocity signal with holdout (question 7).
1. Visualizer and write-up.

## Deliverables

- Preprint on arXiv (cs.CR) and a plain-language blog post.
- Open dataset: EPSS history for KEV CVEs, first-crossing dates, and the KEV
  change log. FIRST's usage agreement allows free use with attribution and is
  silent on redistribution; confirm with epss-chairs before release.
- Static visualizer: per-CVE timeline, threshold slider with tradeoff curve,
  and the event-study chart.
- Scripts that rebuild every number from the raw files.

Share a draft with the FIRST EPSS SIG before publishing.
