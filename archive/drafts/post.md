# Two free signals that flag exploited bugs before CISA does

Draft. Numbers come from `FINDINGS.md` as of 2026-10-16. Charts are in
`archive/drafts/img/`, drawn by `post_charts.py`. Lines marked AUTHOR need a real
detail. Update the live-test section when results land in January.

---

When a second, unrelated person posts exploit code on GitHub for a CVE
that's less than 90 days old, pay attention to that CVE. Same if it shows up
on Hacker News.

That rule takes a few lines of code and runs on free data. Over almost four
years of history it fired about 27 times a month, and it flagged 22.6% of
new entries in CISA's Known Exploited Vulnerabilities catalog before CISA
listed them. Sometimes by months.

![Ivanti, Veeam and WinRAR: the rule fired 106 to 163 days before CISA listed them](img/timelines.png)

Those three are among the longest leads, so they're the best case. When the
rule beats CISA, the typical lead is about 8 days, and a quarter of the time
it's more than 24. A week matters: since 2023, CISA has listed about half
of KEV entries within a week of the CVE going public.

[AUTHOR: one line on why you went looking. A ticket, an argument, a vendor
deck that put EPSS on a slide as "early warning"?]

## Why a second author

One person posting a PoC repo means almost nothing. Some accounts create a
repo for every CVE the day it drops. In December 2022 one of them made
placeholder repos for 4,385 CVEs in four days, and every one of them is gone
now.

A second, independent author is different. Someone else looked at the bug
and thought it was worth writing code for. On its own, that rule runs about
13 to 17 alerts a month, and 12% to 18% of them end up in KEV, depending on
how long you wait.

Hacker News catches a different set of bugs. Of 643 new KEV entries, the
PoC rule alone flagged 12.9% early, Hacker News alone 4.7%, and both 5.0%.

## How it compares to EPSS

EPSS is the obvious yardstick. It's free, it's good, and it's what most
teams already use to prioritize. So I held both to the same alert budget:
only CVEs at most 90 days old, at roughly the same number of alerts a month.

![Same alert load: the free rule flags 22.6% of new KEV entries early, EPSS 7.9%](img/head-to-head.png)

| Rule | Alerts/month | Hit rate | Caught before KEV |
|---|---|---|---|
| A 2nd GitHub author publishes a PoC, or the CVE hits Hacker News | 26.8 | 11.8% | 22.6% |
| EPSS reaches 0.10 | 28.4 | 5.0% | 7.9% |

On brand-new bugs, the rule catches 2.9 times as many before CISA lists
them, and each alert is 2.4 times as likely to be real. "Hit rate" means the
CVE landed in KEV within a year. KEV misses a lot (more on that below), so
every hit rate here is a floor.

## EPSS is built for a different job

That table isn't a knock on EPSS. Brand-new bugs are the hardest case for
any model, and EPSS is very good at the job it's mostly used for: ranking
the huge backlog of older CVEs.

![EPSS warns early on 69% of old CVEs before CISA lists them, and 16% of brand-new ones](img/epss-by-age.png)

For CVEs more than two years old when CISA lists them, EPSS crossed 0.10
first 69% of the time, with a median lead of almost a year. Its ranking held
up through the 2026 CVE flood too. The top 5% of EPSS scores caught about
30% of the next month's KEV listings every year from 2023 to 2026, while the
number of scored CVEs grew 62%.

New bugs are different. There's very little time, and very little evidence
yet. EPSS also takes KEV membership as one of its inputs, as the EPSS v3
paper says, so its score moves when CISA lists a bug. That's by design. It
just means EPSS tends to move with KEV on new bugs, not ahead of it.

![Share of new KEV CVEs at EPSS 0.10 or above, by day relative to listing](img/epss-catches-up.png)

One thing for anyone evaluating EPSS: use the score from the day you would
have seen it. Graded with today's scores, KEV CVEs listed since 2022 look
about 2.3 to 2.9 times better than they did at the time, because today's
score already knows about the listing. That's a mistake in the evaluation,
not in EPSS.

## It held up when I tried to break it

- I replayed weekly snapshots of PoC-in-GitHub to get back repos that were
  later deleted. 13,561 of 39,376 were gone, and the result held with them
  in.
- I dropped any author who'd made repos for 20 or more CVEs in the previous
  30 days. The hit rate went slightly up.
- I split by year and held years out. It held.
- I checked whether GitHub stars and forks beat authorship. At the same
  volume, they didn't.

## Where to trust it

Not every alert is equal. The hit rate swings from 25% on critical bugs to
4% on cross-site scripting.

![Rule hit rate by CVE type, from 25% on CVSS 9-10 to 4% on XSS](img/where-it-works.png)

The critical-bug number held in both halves of the data. Dropping XSS and
anything under CVSS 7 cuts a quarter of the alerts and only a tenth of the
hits. I picked that filter after seeing the data, so it's in the live test
as a second check, not the main one.

## What nothing warns you about

New KEV entries come in two kinds.

230 were zero-days that a vendor disclosed as already exploited, mostly
memory corruption bugs in Apple, Microsoft and Google products. Nothing
public warns on those, because there's nothing public until the vendor says
so. Then CISA moves fast: once Microsoft marks a CVE "Exploitation
Detected", it's in KEV the same day or the next 89% of the time.

The other 413 are where early warning is possible. Public exploit code came
before the KEV listing for 41.9% of them.

## KEV misses most of what gets exploited

Shadowserver runs honeypots and tags the CVEs it sees attacked. Of 982 CVEs
its honeypots have caught being exploited, 689 aren't in KEV.

![70% of exploited CVEs seen by honeypots aren't in KEV, by vendor](img/kev-gap.png)

The gaps are consumer routers and CVEs with no product mapping. TOTOLINK: 13
of 13 missing. Wavlink: 7 of 7. CVEs without a CPE in NVD: 81 of 82.

That last one matters if you match vulnerabilities to an asset inventory.
41.5% of CVEs from 2025 on that have public exploit code have no CPE in NVD.
If your scanner matches on CPE, those bugs don't exist for you.

Counting a honeypot sighting as a hit too, the rule with nuclei templates
added runs about 41 alerts a month at 16.8%. EPSS at 0.10 runs about 36 at
7.9%.

One caveat. Shadowserver only tags a CVE after it writes a detection rule,
and it doesn't tag backwards. A first sighting can trail the first real
attack by weeks, and the rules lean toward bugs with public exploit code. So
I only use whether a CVE got tagged, not when.

## I'm testing it live

Backtests are easy to fool yourself with. So on 2026-10-16 I wrote the rule
down and committed it to git at 00:32, a minute before the first run. It
runs every day on new CVEs for 90 days, and the commit history timestamps
every alert.

It tests two versions of the rule:

- The one this post leads with: a 2nd-author PoC or a Hacker News mention.
- A second author or a nuclei template, which the honeypot numbers above
  favor.

Each one is compared with EPSS at whichever threshold, from 0.02 to 0.10,
gives about the same number of alerts. A hit means KEV or a honeypot
sighting within 180 days, which is stricter than the one-year KEV window in
the table up top. On that scoring, the backtest puts the headline rule at
36 alerts a month and 11.2%.

Later that same day, before any alert had an outcome, I added the Hacker
News version, the lower EPSS thresholds and a CVSS filter. The first plan
only compared against EPSS at 0.10, which turned out to fire so rarely
under the new model that the comparison couldn't have a winner. The same
amendment drops EPSS alerts on days when the model lifts hundreds of CVEs
at once, like 2026-08-23, so one recalibration can't pick the winning
threshold. The amendment and the reason for it are in the repo with their
timestamps.

Results land in January, with final scoring in July once every alert has
had 180 days to play out. I'll post them either way.

[AUTHOR: link to the repo, once public.]

One thing to watch if you use a fixed EPSS threshold. On 2026-06-15 the
daily EPSS files switched to a new model, which is very likely the EPSS v5
that Empirical Security announced in May. It scores new bugs on a different
scale. It still reacts to exploit code, but a new nuclei template now lifts
a score about four times where the old model lifted it about a hundred. In
September, only 6% of new CVEs with a fresh template reached 0.10 within
two weeks. In August it was 17%, and under the old model it was 25% to 60%
every month. If you alert at 0.10, you'll get far fewer alerts on new bugs.
About 0.05 gets you the old volume.

![Share of new CVEs at EPSS 0.10 or above two weeks after a nuclei template, by month](img/epss-v5.png)

Lower scores aren't wrong by themselves. Whether v5 is right to be quieter
is one of the things the live test will show.

## What to actually do

Keep using EPSS to rank your backlog. It's good at that.

For bugs less than 90 days old, add two cheap triggers. When a second person
publishes exploit code for something in your stack, treat it like a real
alert. When a nuclei template lands for something you run, scan your own
internet-facing systems that day.

When the vendor says "exploited", patch. CISA is going to agree with them
tomorrow anyway.

---

How I counted: EPSS scores as published each day, never today's scores
looking back. "New" means at most 90 days since NVD publication. Backfill
batches and EPSS model-switch days are left out. Every number reproduces
from the repo.

Credit: EPSS (FIRST, first.org/epss), CISA KEV, PoC-in-GitHub (nomi-sec),
ProjectDiscovery nuclei-templates, Shadowserver via CIRCL
vulnerability-lookup, Hacker News via Algolia. The closest prior work on
GitHub signals is the GPM paper by Akhoundali, Rietveld and Gadyatskaya
(arXiv 2609.31004).
