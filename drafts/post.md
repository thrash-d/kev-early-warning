# EPSS doesn't warn you about new bugs, and two free signals do

Draft. Numbers come from `FINDINGS.md` as of 2026-10-16. Charts are in
`drafts/img/`, drawn by `post_charts.py`. Lines marked TODO
wait for the live watch to finish (alerts through 2027-01-13, scoring
2027-07-12). Lines marked AUTHOR need a real detail.

---

If a bug gets exploited within a few weeks of disclosure, EPSS almost never
tells you first.

I pulled every daily EPSS file back to April 2021, about 2,000 of them, and
lined them up against CISA's Known Exploited Vulnerabilities catalog. For
CVEs that CISA listed within 90 days of publication, EPSS crossed 0.10
before the listing 15.9% of the time. When it did, it beat CISA by a median
of 12 days.

That's for the CVEs EPSS had scored at all. Count the ones it hadn't scored
yet and it drops to 9%.

[AUTHOR: one line on why you went looking. A ticket, an argument, a vendor
deck that put EPSS on a slide as "early warning"?]

## Most of the time there's no "early" to warn in

Since 2023, about half of KEV entries get listed within a week of the CVE
going public. In 2026 the median is 4 days.

So the window is small before any signal shows up. A lot of what people read
as EPSS "predicting" exploitation is EPSS catching up.

You can see it in the scores. Line up every CVE that CISA listed within 90
days of publication on its listing day. The share at 0.10 or above creeps
along for two months, then goes from 14% on the listing day to 32% the day
after.

![Share of fresh KEV CVEs at EPSS 0.10 or above, by day relative to listing](img/epss-catches-up.png)

The jump shows up with the
2023 model and stays in every model since. It isn't there under the 2022
model. The EPSS v3 paper lists KEV membership as one of its inputs, so part
of the score is the catalog you were trying to get ahead of.

That makes one common evaluation mistake worse. If you grade EPSS against
KEV using today's scores, you're grading it with the answer key stapled on.
For KEV CVEs listed since 2022, scores from the day before listing put 33%
above 0.10. Today's scores put 77% there. Point-in-time recall gets
overstated by 2.3x to 2.9x.

## The comparison that matters is alerts per month

Recall alone is a useless number for a SOC. Alert on everything and you
catch everything. The real question is what you catch for the alerts you can
actually work.

So I fixed the budget. Every rule only fires on CVEs that are at most 90
days old, which is the only window where "early" means anything. Then I
compared at roughly the same volume.

| Rule | Alerts/month | Hit rate | Caught before KEV |
|---|---|---|---|
| A 2nd GitHub author publishes a PoC, or the CVE hits Hacker News | 26.8 | 11.8% | 22.6% |
| EPSS reaches 0.10 | 28.4 | 5.0% | 7.9% |

![Same alert load: the free rule flags 22.6% of new KEV entries early, EPSS 7.9%](img/head-to-head.png)

Same alert load. The two free public signals catch 2.9 times as many CVEs
before CISA lists them, and an alert is 2.4 times as likely to be real.

"Hit rate" means the CVE landed in KEV within a year. KEV misses a lot (more
on that below), so every hit rate here is a floor.

The 2nd-author part does the heavy lifting. One person posting a PoC repo
means almost nothing. There are accounts that create a repo for every CVE
the day it drops, and in December 2022 one of them made placeholder repos
for 4,385 CVEs in four days. All of them are gone now. A second, independent
author is a different story. That rule alone runs about 13 to 17 alerts a
month at 12% to 18% precision, depending on how long you wait for the KEV
listing.

It held up when I tried to break it:

- I replayed weekly snapshots of PoC-in-GitHub to get back repos that were
  later deleted. 13,561 of 39,376 were gone, and the result held with them
  in.
- I dropped any author who'd made repos for 20 or more CVEs in the previous
  30 days. Precision went slightly up.
- I split by year and held years out. It held.
- I checked whether stars and forks beat authorship. At the same volume,
  they didn't.

Here's what that looks like on real bugs. These are three of the longest
leads, so they're the best case, not the typical one. When a 2nd-author PoC
beats CISA, the median lead is 8 days, and a quarter of the time it's more
than 24. EPSS's median lead is longer, 13 days, but it warns on less than
half as many of these CVEs: 53 against 115.

![Ivanti, Veeam and WinRAR: the rule fired 106 to 163 days before CISA listed them](img/timelines.png)

Ivanti Endpoint Manager is the cleanest one. Exploit code from two different
authors and a nuclei template were public by mid-June 2024. EPSS sat at
0.0007 for the next three and a half months. CISA listed it on October 2.
Two days later EPSS was at 0.36.

A rate-of-change rule on EPSS didn't help either. I tuned "the score jumped
10x in a week" on 2022 to 2024 and ran it once on 2025. It fired more often
than the plain 0.10 rule and was right less often.

## Where to trust it

Not every alert is equal. Over a year and a half of alerts, the hit rate
swings from 25% on critical bugs to 4% on cross-site scripting.

![Rule hit rate by CVE type, from 25% on CVSS 9-10 to 4% on XSS](img/where-it-works.png)

The critical-bug number held in both halves of the window. Dropping XSS and
anything under CVSS 7 cuts a quarter of the alerts and only a tenth of the
hits. I picked that filter after seeing the data, so it's in the live test
as a second check, not the main one.

## The bugs nothing warns you about

Fresh KEV entries come in two kinds, and they behave nothing alike.

230 of them were zero-days a vendor disclosed as already exploited. These are
mostly memory corruption bugs in Apple, Microsoft and Google products. No
public signal warns on them, because there's nothing public until the vendor
says so. Then CISA moves fast: once Microsoft marks a CVE "Exploitation
Detected", it's in KEV the same day or the next 89% of the time.

The other 413 are where early warning lives. A public PoC came before the
KEV listing for 41.9% of them.

So if someone sells you early warning on the first kind, ask how.

## KEV misses most of what gets exploited

Shadowserver runs honeypots and tags the CVEs it sees attacked. Of 982 CVEs
its honeypots have caught being exploited, 689 aren't in KEV.

The gaps are consumer routers and CVEs with no product mapping. TOTOLINK: 13
of 13 missing. Wavlink: 7 of 7. CVEs without a CPE in NVD: 81 of 82.

![70% of exploited CVEs seen by honeypots aren't in KEV, by vendor](img/kev-gap.png)

That last one matters for anyone matching vulnerabilities to an asset
inventory, because 41.5% of CVEs from 2025 on that have a public PoC have no
CPE in NVD. If your scanner matches on CPE, those bugs don't exist for you.

When I score the rules against "KEV or honeypot within 180 days" instead of
KEV alone, the gap gets wider. A nuclei template or a 2nd-author PoC runs
about 41 alerts a month at 16.8%. EPSS at 0.10 runs about 36 at 7.9%.

One honest caveat. Shadowserver only tags a CVE after it writes a detection
rule, and it doesn't tag backwards. So a first sighting can trail the first
real attack by weeks, and Shadowserver writes rules for bugs it knows how to
detect, which tilts things toward CVEs with public exploit code. I don't
trust the honeypot timing numbers, and you won't find them here. Whether a
CVE got tagged at all is a cleaner question.

## I'm testing it live

Backtests are easy to fool yourself with, so I wrote the rule down and
committed it to git before the first alert, on 2026-10-16. Then I let it
run on new CVEs for 90 days without touching it.

TODO: the result. Alerts per month, hit rate against KEV or honeypot, and
the same for the EPSS arm. The pre-registered baselines were 40.8 a month at
16.8% for the rule and 36.5 a month at 7.9% for EPSS.

There's a twist I didn't plan for. The EPSS arm barely fires. EPSS v5 went
live in June 2026, and since August it has mostly stopped lifting new CVEs
past 0.10, even after a nuclei template lands. Under the old model, 25% to
60% of fresh CVEs with a new template crossed 0.10 within two weeks. In
September it was 6%.

![Share of new CVEs at EPSS 0.10 or above two weeks after a nuclei template, by month](epss-v5.png)

It still sees the exploit code. Nearly every one of those CVEs went up
after its template landed. It just goes up about four times where the old
model went up about a hundred, so a 0.10 line drawn for the old model
rarely gets crossed anymore. Why the jump kept shrinking from July to
September under the same model version, I don't know.

TODO: whether v5's quieter scores turned out to be right.

## What to actually do

When a nuclei template lands for something you run, scan your own
internet-facing stuff that day. Don't wait for KEV, and don't wait for EPSS
to cross a line.

When a second person publishes a PoC for a fresh CVE in your stack, treat it
like a real alert. It's right about one time in six to eight, which beats
almost anything else you get for free.

When the vendor says "exploited", patch. CISA is going to agree with them
tomorrow anyway.

[AUTHOR: optional closing line that circles back to the opening. Something
like EPSS being good at the job it actually does, ranking the giant backlog,
just not this one.]

---

Notes for the final pass:

- EPSS ranking skill is real and held steady through the 2026 CVE surge
  (top-5% recall about 30% every year). Say so somewhere, so this doesn't
  read as an EPSS hit piece.
- Methods appendix or link: point-in-time scores only, backfill batches
  excluded, model-switch days excluded, every number reproducible from the
  repo.
- Credit: EPSS (FIRST, first.org/epss), CISA KEV, PoC-in-GitHub (nomi-sec),
  ProjectDiscovery nuclei-templates, Shadowserver via CIRCL
  vulnerability-lookup, Hacker News via Algolia. Cite the GPM paper
  (Akhoundali, Rietveld, Gadyatskaya, arXiv 2609.31004) as the closest prior
  work on GitHub signals.
