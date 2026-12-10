# Draft email to the FIRST EPSS SIG

Not sent. To: epss-chairs@first.org (the contact the EPSS FAQ gives). Attach
or link `archive/drafts/post.md` once it's in shape to share.

[AUTHOR: send from which address? It decides whether this goes out as
Thrash'd.]

---

Subject: Point-in-time EPSS against KEV: draft findings and three questions

Hi,

I've been backtesting EPSS against CISA KEV using every daily score file
since 2021-04-14, scoring each CVE only with what was published on that day.
Before I publish a write-up, I'd like the SIG to see it and tell me where I
got it wrong.

The short version:

- For CVEs listed in KEV within 90 days of publication, EPSS reached 0.10
  before the listing 15.9% of the time, with a median lead of 12 days.
- The post-listing jump in scores appears from the v2023.03.01 model onward
  and is absent under v2022.01.01. I read that as KEV membership acting as a
  feature, as the v3 paper describes. I'd like to describe it accurately.
- At a matched budget of about 27 alerts a month on CVEs at most 90 days
  old, "a 2nd independent GitHub author publishes a PoC, or the CVE is
  mentioned on Hacker News" caught 22.6% of fresh KEV listings in advance at
  11.8% precision. EPSS at 0.10 caught 7.9% at 5.0%.
- Ranking skill held steady through the 2026 CVE surge. Top-5% recall of the
  next 30 days' KEV listings stayed near 30% every year from 2023 to 2026.

Questions:

1. I'd like to publish a derived dataset: the EPSS history of KEV CVEs and
   the first day each CVE crossed a set of thresholds, with attribution. The
   usage agreement grants free use and asks for attribution, but doesn't
   mention redistribution. Is publishing that subset OK?
2. A recent paper (Akhoundali, Rietveld and Gadyatskaya, arXiv 2609.31004)
   says its GitHub Popularity Metric was integrated into EPSS v5. Can you
   confirm that? Is the 2026-06-15 model switch v5?
3. Since about August 2026, the current model rarely lifts fresh CVEs past
   0.10. Fresh CVEs at or above 0.10 fell from 66 to 80 a day through
   mid-August to 26 on 2026-10-14, while the fresh CVE count doubled. Of
   fresh CVEs that got a nuclei template, 6% reached 0.10 within two weeks
   in September, against 25% to 60% a month under the previous model. The
   drop starts two months after the switch. Is an input feed lagging, or is
   this how the model is meant to behave?

The code and every table are in a repository I can share. I'm happy to send
the draft write-up or join a SIG call.

Thank you,

[AUTHOR: sign-off]
