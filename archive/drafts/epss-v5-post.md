# EPSS v5 quietly stopped crossing your 0.10 line

Draft for Medium. Numbers from `epss_v5.py` as of 2026-10-16. Chart:
`archive/drafts/img/epss-v5.png`. Lines marked AUTHOR need a real detail.

---

If you alert when a new CVE's EPSS score crosses 0.10, you've been getting
fewer alerts since June. It isn't because fewer bugs are getting exploit
code.

On 2026-06-15 the daily EPSS files switched to a new model, version
v2026.06.15. Empirical Security announced EPSS v5 a month earlier, so this
is very likely v5 going live. I've been pulling every daily EPSS file
back to 2021 for a bigger project, so I could line up the old model and the
new one on the same kind of bug.

Here's what changed.

## New CVEs with exploit code don't cross 0.10 anymore

Take every CVE that got its first nuclei template within 90 days of going
public. A nuclei template means anyone can scan for the bug with a free
tool, which is about as loud a public signal as you get.

Under the old model, 25% to 60% of those CVEs were at 0.10 or higher two
weeks after the template landed, every month from June 2025 to May 2026.

Under v5:

- June: 40% (only 10 CVEs)
- July: 32%
- August: 17%
- September: 6%

![Share of new CVEs at or above 0.10 two weeks after a nuclei template, by month](img/epss-v5.png)

## It still sees the exploit code

My first guess was a broken input feed. It isn't.

Every one of those CVEs' scores moved after its template landed, and 94% to
100% of them went up by half or more, in every month from July to September. So
the data is getting in. What changed is how far the score moves.

v5 starts new CVEs about ten times higher than the old model did. A new
CVE's median score two weeks after publication went from about 0.00035 to
about 0.0026. Then a template lifts it about four times. The old model
lifted it about a hundred times. Two weeks after a template, the median
score is now about 0.02. Before v5 it was 0.04 to 0.16.

So a CVE with public exploit code now sits around 0.02. That's well above a
random new CVE, but nowhere near 0.10.

## The alert count is falling while the CVE count climbs

For CVEs published after the switch, here's how many first crossed 0.10
within 90 days:

| Month | Crossed 0.10 | Crossed 0.05 | New CVEs published |
|---|---|---|---|
| July | 32 | 41 | 9,919 |
| August | 24 | 47 | 12,719 |
| September | 17 | 27 | 15,074 |

Fewer alerts every month, on 50% more CVEs. From mid-2025 through July 2026,
20 to 47 new CVEs a month crossed 0.10. Under v5, 0.05 gets you about that volume.

The part I can't explain is that the jump after a template kept shrinking
from July to September, and the model version string never changed. A fixed
model should react to the same input the same way. Something else feeding
it must have moved, and the public files don't show what.

## Is v5 right?

I don't know yet, and neither does anyone else outside Empirical Security.
Lower scores aren't wrong by themselves. If most of those templated CVEs
never get exploited, v5 is just being honest about it.

I'm testing that now. On 2026-10-16 I committed an alert rule to git before
it fired once, and it's running on new CVEs for 90 days with an EPSS 0.10
arm beside it. Results land in January, with the final scoring in July.

[AUTHOR: link to the repo or the full write-up, once public.]

## What to do in the meantime

- If you have a hardcoded EPSS 0.10 threshold, look at what it fired on
  since June. For new CVEs, it's probably close to nothing.
- If you want the old volume back, 0.05 is roughly it under v5. Or switch to
  a percentile, which moves with the model instead of against it.
- Don't wait on EPSS for new bugs. When a nuclei template lands for
  something you run, scan your own internet-facing stuff that day.

---

How I counted: EPSS scores as published each day, never today's scores
looking back. "New" means at most 90 days since NVD publication. Template
dates are the first commit adding the template to nuclei-templates' main
branch. Any two-week window that spans the model switch is left out.

EPSS scores come from FIRST, first.org/epss.
