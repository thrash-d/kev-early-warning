# Draft email to the GPM authors

Not sent. To: Jafar Akhoundali, Kristian Rietveld and Olga Gadyatskaya
(Leiden). [AUTHOR: take the addresses from the arXiv 2609.31004 PDF.]

---

Subject: Your GitHub Popularity Metric and a related early-warning result

Hi,

I read "GitHub Engagement Signals for CVE Prioritization: The GitHub
Popularity Metric (GPM)" with interest. I've been working on something
close, and I'd like to cite your paper correctly and hear whether my results
square with yours.

My question is narrower than yours: does a public signal fire before a CVE
reaches CISA KEV, how early, and at what alert volume? On GitHub, the rule
that worked best was authorship, not engagement. I alert when a second
distinct owner publishes a non-fork PoC repo, and only while the CVE is at
most 90 days old. Every repo PoC-in-GitHub ever listed counts, including
13,561 later deleted, which I recovered by replaying its weekly history.

- 2nd-owner rule: about 13 to 17 alerts a month at 12% to 18% precision
  against KEV, depending on the follow-up window.
- EPSS at 0.10 with the same age limit: about 27 a month at 4% to 5%.
- In a GH Archive window (2023-01-13 to 2024-06-03), stars plus forks at
  matched volume did no better than authorship. At about 10 alerts a month,
  2nd owner reached 20.6% precision and stars plus forks of 20 or more
  reached 19.3%.

Two questions:

1. Your abstract says GPM was integrated into EPSS v5. Is there a public
   source for that I can cite, such as an EPSS announcement or a talk?
2. Did you look at lead time before KEV listing, or at precision for CVEs at
   most 90 days old? I couldn't find it in the paper, and I don't want to
   claim it as new if you've measured it.

I'm happy to share the code and tables, or the draft write-up before it
goes out.

Thank you,

[AUTHOR: sign-off]
