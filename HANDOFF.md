# Who warns first: research handoff

Read this file first. It holds everything the project has learned so far, how
to rebuild it, what makes it new, and what comes next. Detailed tables live in
`FINDINGS.md` and the citation map in `PLAN.md`.

Last updated: 2026-10-16.

## The question

Which free public signals warn that a vulnerability will be exploited, and how
early? The study compares the EPSS score, CISA's Known Exploited
Vulnerabilities catalog (KEV), CISA's SSVC labels, vendor "exploited" flags,
public exploit code (GitHub proof-of-concept repos, nuclei templates,
Metasploit, Exploit-DB) and public chatter (Hacker News, Bluesky, Mastodon,
Telegram). It measures each against two outcomes: KEV listing, and the first
attack that Shadowserver honeypots observed.

## Working rules for this project

- The project lives in the personal `to-github` folder. Ask before creating
  a git repo or pushing. The `data` folder never goes in git.
- No credentials or API keys. Every source is public and free.
- No integration with employer systems or client data.
- Owner preferences: chat in the cave-tone voice; commands as single lines;
  no AI attribution anywhere; technical files follow Google developer
  documentation style. A Vale slop-linter hook checks Markdown edits:
  sentence-case headings, no em dashes, at most four bold phrases.
- Python with DuckDB 1.5.6 for queries and numpy for the one model. No
  scikit-learn. Run scripts from the project folder; they use relative paths.

## Where everything is

| Path | What it holds |
|---|---|
| `HANDOFF.md` | This file |
| `FINDINGS.md` | Every result table, with the script that produces it |
| `PLAN.md` | Research questions, methods, prior work and novelty review |
| `data/kev.duckdb` | All loaded tables, about 4.7 GB |
| `data/epss/` | 2,001 daily EPSS files, 2021-04-14 to 2026-10-14 |
| `data/kev.json`, `data/kev.csv`, `data/kev-data/` | KEV catalog and its git history from 2025-01-27 |
| `data/nvd/` | NVD yearly feeds, 2002 to 2026 |
| `data/sources/` | Exploit, vendor, social, honeypot and SSVC sources |
| `figures/event_study.png` | Static chart of EPSS around KEV listing |
| `viz/` | Dashboard datasets and page source |
| `watch/` | Live watch alert ledger and status, written by `early_watch.py` |
| `watch/state/` | Live watch working state, committed by the workflow |
| `data/watch/` | Live watch download cache, not in git |
| `archive/drafts/` | Old unsent post and emails, archived 2026-12-10 (K: old) |
| Dashboard | https://claude.ai/artifact/MPJFym8rwVFX1FhmvBds9c (private until shared). `export_viz.py` writes its data to `viz/`; `viz/index.html` is the page |

The `data` folder is about 14 GB. The C: drive had about 22 GB free when the
downloads started.

## Data sources

| Source | Location | Coverage | Built by |
|---|---|---|---|
| EPSS daily scores | `data/epss/` | 2021-04-14 on; 9 days missing upstream | Download loop (below) |
| KEV catalog | `data/kev.json` | 1,746 entries | curl |
| KEV change history | `data/kev-data/` | 2025-01-27 on, 326 snapshots | git clone of cisagov/kev-data |
| NVD | `data/nvd/` | 408,198 CVEs | curl, yearly feeds |
| PoC-in-GitHub | `data/sources/poc-in-github/`, `poc-history/` | Full git history, replayed weekly from 2021 | git clone of nomi-sec/PoC-in-GitHub |
| nuclei-templates | `data/sources/nuclei-templates/` | 2020 on | blob-less git clone |
| Metasploit | `data/sources/metasploit/` | 2006 on | blob-less git clone |
| Exploit-DB | `data/sources/exploitdb_files_exploits.csv` | 1988 on | curl from GitLab |
| MSRC exploited flags | `data/sources/msrc/` | 2017 on | MSRC CVRF API |
| Project Zero 0-days | `data/sources/p0_itw.csv` | 2014 on | Google Sheet CSV export |
| Hacker News | `data/sources/hn/` | 2021-04-14 on, 3,926 CVE mentions | `hn_fetch.py` |
| CISA SSVC labels | `data/sources/ssvc_history.csv` | 2024-04-24 on, 198,429 CVEs | `ssvc_build.py` |
| #StopRansomware | `data/sources/stopransomware.csv` | 25 advisories, 48 CVEs | `stopransomware_build.py` |
| CIRCL sightings | `data/sources/circl_sightings.csv` | 644,019 sightings; honeypots from 2024-10-24 | `circl_build.py` |
| GH Archive | `data/sources/gharchive/` | Clean only 2023-01-13 to 2024-06-03 | `gharchive_build.py` |

EPSS download, one line in PowerShell, run from the project folder:

```
$d=[datetime]'2021-04-14'; $o="$PWD\data\epss"; New-Item -ItemType Directory -Force $o | Out-Null; while ($d -lt (Get-Date).Date) { $f="epss_scores-$($d.ToString('yyyy-MM-dd')).csv.gz"; if (-not (Test-Path "$o\$f")) { curl.exe -sf -o "$o\$f" "https://epss.empiricalsecurity.com/$f" }; $d=$d.AddDays(1) }
```

## Rebuild order

`fetch_data.sh` downloads every input in about an hour. Run every script
from the repo root with the venv from `requirements.txt`. Each one reads
`data/kev.duckdb` and creates or replaces its own tables.

1. Source builders, which need no database: `ssvc_build.py`,
   `circl_build.py --fetch`, `ransomware_flips.py`, `stopransomware_build.py`,
   `gharchive_build.py`.
1. `ingest.py`: tables `epss`, `epss_files`, `kev`, `nvd`. About 8 minutes.
1. `replicate.py`: table `kev_epss`, the EPSS history of KEV CVEs.
1. `phase2.py`: table `cve_cross`, first day each CVE crossed each threshold.
1. `signals.py`: table `signals`, first-seen dates per CVE for nuclei,
   Metasploit, PoC-in-GitHub, Exploit-DB, MSRC, Project Zero and Hacker News.
1. `robustness.py`: tables `poc_repos`, `poc_repos_hist`, `poc_repos_seen`.
   About 8 minutes.
1. Analyses: `event_study.py`, `shootout.py`, `rigor.py`, `inflation.py`,
   `kev_stability.py`, `survival.py`, `velocity.py`.
1. `nvd_enrich.py`: table `nvd_enrich`.
1. `fake_poc.py`, `calibration.py`, `lev.py` (creates table `lev`).
1. `honeypot.py`: tables `circl` and `ssvc`. Then `detection_lag.py`,
   `hn_eval.py`, `ssvc_eval.py`, `epss_v5.py` and `vendor_rule.py`.
1. `ransomware_lag.py`, `ransomware_model.py`, `gh_engagement.py` (tables
   `gh_repos` and `gh_daily`), `export_viz.py`, then `post_charts.py` for the post's
   charts in `archive/drafts/img/`.

A recurring bug: `avg(condition)` in DuckDB skips rows where the condition is
NULL, which happens on a LEFT JOIN with no match. Wrap every such condition in
`coalesce(..., false)`. The same NULL skip happens when a threshold column
such as `c010` is NULL because the CVE never crossed it. A fourth case in
`phase2.py` reached `FINDINGS.md`; it was fixed and rerun on 2026-10-15.

## Definitions

- Fresh CVE: published at most 90 days before its KEV listing.
- Backfill batches: KEV additions on 2021-11-03 (287), 2022-03-03 (95),
  2022-03-25 (66) and 2022-06-08 (35). Excluded from all timing work.
- EPSS model eras: v1 2021-04-14, v2022.01.01 from 2022-02-04, v2023.03.01
  from 2023-03-07, v2025.03.14 from 2025-03-17, v2026.06.15 from 2026-06-15.
- 2nd-owner PoC rule: the second distinct GitHub owner with a non-fork PoC
  repo created on or after NVD publication.
- POD: share of outcomes with a signal at least one day before. Precision:
  share of signals followed by the outcome within the follow-up window.
- Deployable rule: a signal counts only while the CVE is at most 90 days old.

## What the research found

Against KEV listing:

- EPSS rarely warns before KEV for fresh CVEs: 15.9% at 0.10 among CVEs EPSS
  had already scored, median lead 12 days.
- The post-listing EPSS jump appears from the v2023.03.01 model onward in
  every age cohort and is absent under v2022. The EPSS v3 paper lists KEV
  membership as an input.
- Scoring EPSS against KEV with today's scores overstates point-in-time
  recall by 2.3x to 2.9x.
- Vendor flags reach KEV almost at once: MSRC 89% within one day, Project
  Zero median one day.
- Fresh KEV entries split in two. Vendor-disclosed zero-days (n=230) get no
  public early signal. For the rest (n=413), a public PoC comes first 41.9% of
  the time.
- Deployable 2nd-owner PoC rule: 12% to 18% precision at 13 to 17 alerts per
  month, against EPSS at 0.10 with the same age limit at 4% to 5% and 27 per
  month. Adding Hacker News, at an equal budget of about 27 alerts per month:
  22.6% POD and 11.8% precision against EPSS at 7.9% and 5.0%.
- The result held through every robustness check: fake-PoC filters, a
  replay of deleted repos (13,561 of 39,376 were deleted), matched
  populations, held-out years, bootstrap intervals and bulk-account removal.

Against real attacks, using Shadowserver honeypot sightings for 205 CVEs
published since 2024-11-01:

- KEV misses most observed exploitation: 689 of 982 honeypot-exploited CVEs
  are not in KEV. The largest gaps are consumer routers and CVEs without a
  CPE mapping (81 of 82 missing).
- The first honeypot sighting is a late, rule-gated date, not the first
  attack. Shadowserver tags a CVE only after it writes a detection rule and
  does not tag past events. For 64% of the KEV-listed study CVEs, CISA had
  confirmed exploitation a median 29 days before the first sighting. Old CVEs
  appear in same-day batches, which are rule releases. See
  `detection_lag.py`. Lead times below are upper bounds.
- nuclei templates came before the first sighting 66.8% of the time, median
  76 days, at 21.7% precision and 24 alerts per month.
- EPSS at 0.10 came before the first sighting 49.8% of the time, median 72.5
  days.
- nuclei plus any PoC comes before 76% of first sightings at about 142 alerts
  per month internet-wide. 6.8% of sightings had no prior signal.
- The precision tables use "sighted at all within 180 days", which the
  timing lag affects less. Shadowserver writes rules for bugs it knows how to
  detect, so CVEs with public exploit code are more likely to be labeled
  attacked at all. That favors PoC and nuclei signals over EPSS.

Other findings:

- 41.5% of CVEs published since 2025 with public PoC code have no CPE in NVD.
  335 have PoCs from two or more authors and no CPE.
- EPSS ranking held steady through the 2026 CVE surge: top-5% recall near
  30% every year from 2023 to 2026.
- NIST's LEV and LEV2 metrics agree closely, but their sum implies about
  85,000 exploited CVEs against 1,440 in KEV, and LEV does not rank future
  KEV additions.
- CISA's SSVC "active" label mirrors KEV. Its "poc" label leads KEV by a
  median 11.5 days but fires about 876 times per month at 0.30% precision.
- CISA's ransomware flag lags KEV listing by a median 352 days. A PoC before
  listing raises the chance of a later ransomware tag 1.7x. A listing-day
  model reaches AUC 0.62; consumer and mobile vendors are almost never tagged.
- One account, Live-Hack-CVE, created placeholder repos for 4,385 CVEs over
  four days in December 2022, 1,477 of them in the analysis set. Outside that wave, EPSS reacts to later-deleted PoCs as often as
  to surviving ones in 2023 and 2025, but about a third as often in 2024 and
  2026.
- Median days from CVE publication to first PoC, by year (`viz/poc_speed.csv`):
  15, 88, 30.5, 17, 11 and 10 from 2021 to 2026. Starting the trend at 2023
  overstates it. Recent years are right-censored, since late-2026 CVEs have
  only had time for fast PoCs, which pulls the median down. CVE volume roughly
  tripled from 2021; no script checks which CNAs drove it.

Results that did not hold or could not be tested:

- Barracuda's 19% / 57% / 23% split only partly replicates; "never" comes out
  12% to 14%.
- Edge devices are not the blind spot. They get early warning most often.
- Combining PoC with EPSS context lowered precision.
- Star and fork velocity did not beat the 2nd-owner rule, and EPSS velocity
  did not beat the EPSS level (`velocity.py`, tested on 2025).
- Kaplan-Meier curves (`survival.py`) confirm the precision figures are not
  biased by recent, unresolved warnings.
- Hour-level timing against KEV cannot be tested; KEV publishes no listing
  time.

## What makes this new

Novelty review from three web scouts on 2026-10-15. Details and citations are
in `PLAN.md`.

| Finding | Status |
|---|---|
| Hacker News as an early-warning signal | No prior work found |
| MSRC and Project Zero lag to KEV | No measured study found |
| Model-switch threshold storms in EPSS | No prior work found |
| SSVC label timing and precision | No prior work found |
| LEV checked against later KEV additions | Answers NIST's own open items |
| Honeypot race across ten signals with precision | No prior work found |
| 2nd-owner rule with lead time, volume and precision | Partial: GPM, arXiv 2609.31004, counts GitHub engagement |
| Deleted-repo replay | Partial: a 2026 Leiden thesis tracked deletions |
| Ransomware flag lag and PoC link | Partial: GreyNoise counted 59 flips in 2025 |
| Current-score inflation | Already published by Paul, IEEE DataPort 2026 |

The combination is the contribution: point-in-time EPSS, many free signals,
precision and alert volume rather than recall alone, and two ground truths
(KEV and honeypot attacks). The GPM paper says it feeds EPSS v5; EPSS has not
confirmed that publicly.

## Limits to state in any write-up

- Honeypots see only network-reachable, mass-exploited bugs.
- KEV is incomplete, so precision against KEV alone is a floor.
- GH Archive data has a gap from 2024-06 to 2025-09.
- Deleted does not always mean fake.
- Weekly snapshots miss repos deleted within a week.
- Telegram and Exploit-DB timestamps before 2024 look backfilled.
- Attributing faster PoCs to AI is not supported by this data.

## Open problems

1. The GPM paper's EPSS v5 link rests only on the authors' word. The
   abstract of arXiv 2609.31004 says "The GPM was integrated into the EPSS
   version 5." Empirical Security's v5 announcement (2026-05-13) mentions an
   improved exploit-code classifier and "published repositories and
   artifacts", but names neither GPM nor GitHub engagement. Treat it as
   claimed, not confirmed; the draft email to the EPSS SIG asks. The
   2026-06-15 model switch in the EPSS files is probably v5 going live.
   TIBlender (arXiv 2606.04580) watches X, Reddit, Telegram and Discord, not
   Hacker News, and reports no measured lead times.
1. EPSS terms, checked 2026-10-16. FIRST's usage agreement grants "the use
   of EPSS scores freely to the public" and asks for attribution where
   possible, citing first.org/epss or Jacobs et al. 2021. It says nothing
   about redistribution either way. The FAQ says partner telemetry behind
   the model cannot be redistributed; the published scores are separate.
   Republishing a derived dataset (KEV-CVE score histories, crossing dates)
   with attribution fits the grant. The draft SIG email asks epss-chairs to
   confirm before the dataset ships.
1. Since 2026-08, EPSS v5 rarely lifts fresh CVEs to 0.10, even after a
   nuclei template: 6% within two weeks in 2026-09, against 25% to 60% under
   the previous model (`epss_v5.py`). The exploit-code feed isn't stalled:
   every templated CVE still rises, just by about four times instead of a
   hundred. Why the jump kept shrinking under one model version is open.

## Live watch

`early_watch.py` is running the pre-registered test from 2026-10-16 to
2027-01-13, with final scoring on 2027-07-12. The `live-watch` GitHub
Actions workflow runs it daily at 15:17 UTC and commits `watch/`, so git
history timestamps every alert. Start a run by hand from the Actions tab
with "Run workflow". Disable the workflow after 2027-07-12.

State carries over in `watch/state/`: NVD dates and scores for CVEs
published since 2026-07-08, every PoC repo seen, first honeypot sightings,
first Hacker News mentions, and each CVE's first EPSS crossing of 0.10,
0.05, 0.03 and 0.02. Each run downloads only what is new: a shallow
PoC-in-GitHub clone, a blob-less nuclei-templates clone, EPSS days after the
last recorded one, the NVD recent feed (yearly feeds weekly), KEV, new CIRCL
sightings and Hacker News days since the last complete one. Downloads go to
`data/watch/`, which git ignores.

The workflow is the only runner. Don't commit a local run: two runners
would fight over `watch/state/`. For a private view of alerts on software
you run, list products in `watch/products.txt`, pull, run it locally, read
`watch/mine.md`, then discard the rest with `git checkout -- watch`. Git
ignores both private files.

The arms and the pass condition are in `FINDINGS.md` under "Live watch",
including the amendment of 2026-10-16. `watch/state/nvd.csv` (about 2 MB) is
rewritten daily and grows until July, so repo history grows with it.

## What comes next

1. Check `watch/status.md` now and then against the baselines in
   `FINDINGS.md`. The workflow keeps it current.
1. The emails in `archive/drafts/` will not be sent, so the questions they ask in
   the open problems above stay unanswered unless the data answers them.
1. Finish `archive/drafts/post.md` after the 90-day run. The placeholders marked
   TODO take the live-watch numbers. It leads with the KEV gap and the
   alert-budget comparison, not honeypot lead times.
1. Optional extras: Bluesky timing beyond CIRCL, ransomware.live victim
   timing (check its terms first), and static PNG charts for social posts.

Practical advice from the findings: when a nuclei template lands for a
product you run, scan your own internet-facing systems that day.
