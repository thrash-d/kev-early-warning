# Who warns first: research handoff

Read this file first. It holds everything the project has learned so far, how
to rebuild it, what makes it new, and what comes next. Detailed tables live in
`FINDINGS.md` and the citation map in `PLAN.md`.

Last updated: 2026-10-15.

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
| Dashboard | https://claude.ai/artifact/Rf4ywkkbqigSd3L7kGJ3Ke (private until shared) |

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

Each script reads `data/kev.duckdb` and creates or replaces its own tables.

1. `ingest.py`: tables `epss`, `epss_files`, `kev`, `nvd`.
1. `replicate.py`: table `kev_epss`, the EPSS history of KEV CVEs.
1. `phase2.py`: table `cve_cross`, first day each CVE crossed each threshold.
1. `signals.py`: table `signals`, first-seen dates per CVE for nuclei,
   Metasploit, PoC-in-GitHub, Exploit-DB, MSRC, Project Zero and Hacker News.
1. `robustness.py`: tables `poc_repos`, `poc_repos_hist`, `poc_repos_seen`.
   Takes about 8 minutes.
1. `event_study.py`, `shootout.py`, `rigor.py`: analyses.
1. `nvd_enrich.py`: table `nvd_enrich`.
1. `fake_poc.py`, `calibration.py`, `lev.py` (creates table `lev`).
1. `honeypot.py`: table `circl`.
1. `ransomware_model.py`, `export_viz.py`.

Some steps ran as one-off queries and have no script yet. Before relying on
them, turn each into a script:

- Table `ssvc` loads `data/sources/ssvc_history.csv` with `read_csv`.
- Tables `gh_repos` and `gh_daily` load the GH Archive CSVs; rename
  `created_at_utc` to `created_at`.
- Ransomware flag flips were diffed from `data/kev-data` history into
  `data/ransomware_flips.json`.
- Hacker News scoring, the signal-combination coverage table, the
  vendor zero-day split and the bulk-owner filter test.

A recurring bug: `avg(condition)` in DuckDB skips rows where the condition is
NULL, which happens on a LEFT JOIN with no match. Wrap every such condition in
`coalesce(..., false)`. The same NULL skip happens when a threshold column
such as `c010` is NULL because the CVE never crossed it. A fourth case in
`phase2.py` reached `FINDINGS.md` and is now fixed in code, pending a rerun.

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

- EPSS rarely warns before KEV for fresh CVEs: 17.8% at 0.10 among CVEs EPSS
  had already scored, median lead 12 days. The 17.8% is overstated by the
  `avg()` NULL bug below; rerun `phase2.py`. `robustness.py` gives 14.6% for
  a similar population.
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
  22.6% POD and 11.8% precision against EPSS at 8.2% and 5.0%.
- The result held through every robustness check: fake-PoC filters, a
  replay of deleted repos (13,561 of 39,376 were deleted), matched
  populations, held-out years, bootstrap intervals and bulk-account removal.

Against real attacks, using Shadowserver honeypot sightings for 205 CVEs
published since 2024-11-01:

- KEV misses most observed exploitation: 689 of 982 honeypot-exploited CVEs
  are not in KEV. The largest gaps are consumer routers and CVEs without a
  CPE mapping (81 of 82 missing).
- nuclei templates warn best: 66.8% before the first attack, median 76 days
  early, 21.7% precision at 24 alerts per month.
- EPSS at 0.10 came before the first attack 49.8% of the time, median 72.5
  days. EPSS is late to KEV, not uniformly late to attacks.
- nuclei plus any PoC catches 76% before the first attack at about 142 alerts
  per month internet-wide. Higher coverage costs over 1,000 alerts per month.
  6.8% of attacks had no prior signal from any source.

Other findings:

- 41.5% of CVEs published since 2025 with public PoC code have no CPE in NVD.
  335 have PoCs from two or more authors and no CPE.
- EPSS ranking held steady through the 2026 CVE surge: top-5% recall near
  30% every year from 2023 to 2026.
- NIST's LEV and LEV2 metrics agree closely, but their sum implies about
  85,000 exploited CVEs against 1,440 in KEV, and LEV does not rank future
  KEV additions.
- CISA's SSVC "active" label mirrors KEV. Its "poc" label leads KEV by a
  median 11.5 days but fires about 879 times per month at 0.30% precision.
- CISA's ransomware flag lags KEV listing by a median 352 days. A PoC before
  listing raises the chance of a later ransomware tag 1.7x. A listing-day
  model reaches AUC 0.62; consumer and mobile vendors are almost never tagged.
- One account, Live-Hack-CVE, created placeholder repos for 1,477 CVEs in
  2022. Outside that wave, EPSS reacts to later-deleted PoCs about as often
  as to real ones.
- Since 2023, the median time from CVE publication to first PoC fell from
  30.5 days to 10 days. CVE volume tripled from 2021, mostly from new CNAs.

Results that did not hold or could not be tested:

- Barracuda's 19% / 57% / 23% split only partly replicates; "never" comes out
  12% to 14%.
- Edge devices are not the blind spot. They get early warning most often.
- Combining PoC with EPSS context lowered precision.
- Star and fork velocity did not beat the 2nd-owner rule.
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
(KEV and honeypot attacks). The GPM paper's claim that it feeds EPSS v5 is
unverified.

## Limits to state in any write-up

- Honeypots see only network-reachable, mass-exploited bugs.
- KEV is incomplete, so precision against KEV alone is a floor.
- GH Archive data has a gap from 2024-06 to 2025-09.
- Deleted does not always mean fake.
- Weekly snapshots miss repos deleted within a week.
- Telegram and Exploit-DB timestamps before 2024 look backfilled.
- Attributing faster PoCs to AI is not supported by this data.

## Open problems from the 2026-10-15 review

Fix these before writing anything up.

1. The honeypot "first attack" date may be a detection date. `honeypot.py`
   uses the CIRCL `creation_timestamp` of the first Shadowserver sighting.
   Shadowserver can only tag a CVE once it has a detection for it, and
   detections are often written from public exploit code. If so, "nuclei
   before first attack" is partly circular. Hints: median publication to
   first attack is 102 days, and Bluesky mentions come first 93.7% of the
   time, which looks like CVE-feed bots posting at publication. Check how
   Shadowserver dates and tags honeypot events, and report lead time against
   publication alongside lead time against the first sighting.
1. The rebuild breaks at `honeypot.py` and `export_viz.py`. Both read table
   `ssvc`, which no script creates.
1. Several `FINDINGS.md` numbers come from inline queries with no script:
   current-score inflation, the HN deployable rule, the PoC-or-HN combination,
   the zero-day split and the bulk-owner filter.
1. `PLAN.md` methods never ran: Kaplan-Meier survival for lead time, the
   velocity signal (question 7), time to KEV by year (question 8), and KEV
   date rewrites and removals (question 6).
1. Novelty is unconfirmed in two places: TIBlender (arXiv 2606.04580) was not
   read in full before claiming Hacker News as new, and the GPM paper's EPSS v5
   link is unverified.
1. EPSS terms of use are unchecked, which blocks the open-dataset deliverable.
1. No `requirements.txt` and no README.
1. The dashboard artifact link belongs to another account. The page source is
   `viz/index.html`.

## What comes next

1. Build `early_watch.py`: a local daily script, run by Windows Task
   Scheduler. Rule: nuclei template or 2nd-owner PoC on a CVE at most 90 days
   old and not yet in KEV. Score each alert against KEV and Shadowserver
   honeypot sightings. Write the rule and its start date into `FINDINGS.md`
   before the first run, then run it for 90 days.
1. Add an optional product list so alerts filter to software in use.
1. Turn the one-off queries listed under "Rebuild order" into scripts.
1. Write the post after the 90-day run. Lead with the honeypot race and the
   KEV gap. Send a draft to the FIRST EPSS SIG and to the GPM authors at
   Leiden before publishing.
1. Optional extras: Bluesky timing beyond CIRCL, ransomware.live victim
   timing (check its terms first), and static PNG charts for social posts.

Practical advice from the findings: when a nuclei template lands for a
product you run, scan your own internet-facing systems that day.
