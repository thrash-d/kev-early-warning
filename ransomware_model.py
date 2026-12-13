"""Which KEV entries will be tagged as used by ransomware? Features known on the listing day only.

Train on listings 2022-2023, test on 2024 (the flag lags listing by a median of about a year).
Label: knownRansomwareCampaignUse = 'Known' as of 2026-10-15.
"""
import duckdb
import numpy as np

BACKFILL_DAYS = ["2021-11-03", "2022-03-03", "2022-03-25", "2022-06-08"]
CONSUMER_VENDORS = ["Apple", "Google", "Android", "Mozilla", "Samsung", "Qualcomm", "Arm", "Chromium"]
AUTH_CWES = ["CWE-287", "CWE-288", "CWE-290", "CWE-306", "CWE-862", "CWE-863"]
INJECTION_CWES = ["CWE-77", "CWE-78", "CWE-94", "CWE-502", "CWE-89", "CWE-22", "CWE-434"]
MEMORY_CWES = ["CWE-119", "CWE-120", "CWE-122", "CWE-125", "CWE-416", "CWE-787", "CWE-843", "CWE-190"]
FEATURES = ["poc_before", "owner2_before", "nuclei_before", "msf_before", "vendor_zero_day", "network",
            "consumer_vendor", "cwe_auth", "cwe_injection", "cwe_memory", "log_age"]

con = duckdb.connect("data/kev.duckdb", read_only=True, config={"TimeZone": "UTC"})
con.execute("SET enable_progress_bar = false")
inlist = lambda xs: ", ".join(f"'{x}'" for x in xs)
backfill = ", ".join(f"DATE '{d}'" for d in BACKFILL_DAYS)

rows = con.execute(f"""
    WITH poc AS (SELECT cve, min(created) AS fs FROM poc_repos_seen GROUP BY cve),
    o2 AS (SELECT cve, created AS fs FROM (
             SELECT cve, created, row_number() OVER (PARTITION BY cve ORDER BY created) rn FROM (
               SELECT p.cve, p.owner, min(p.created) created FROM poc_repos_seen p JOIN nvd n USING (cve)
               WHERE NOT p.fork AND p.created >= n.published GROUP BY 1, 2)) WHERE rn = 2),
    sig AS (SELECT cve, source, min(first_seen)::DATE AS fs FROM signals GROUP BY 1, 2)
    SELECT k.cve, year(k.date_added) AS yr, (k.ransomware = 'Known')::INT AS y,
           coalesce(poc.fs < k.date_added, false)::INT,
           coalesce(o2.fs < k.date_added, false)::INT,
           coalesce(nu.fs < k.date_added, false)::INT,
           coalesce(ms.fs < k.date_added, false)::INT,
           (k.cve IN (SELECT cve FROM sig WHERE source IN ('msrc_itw', 'p0_itw') AND fs <= k.date_added))::INT,
           (n.attack_vector = 'NETWORK')::INT,
           (k.vendor IN ({inlist(CONSUMER_VENDORS)}))::INT,
           (n.cwe IN ({inlist(AUTH_CWES)}))::INT,
           (n.cwe IN ({inlist(INJECTION_CWES)}))::INT,
           (n.cwe IN ({inlist(MEMORY_CWES)}))::INT,
           ln(1 + greatest(k.date_added - n.published, 0))
    FROM kev k JOIN nvd n USING (cve)
    LEFT JOIN poc USING (cve) LEFT JOIN o2 USING (cve)
    LEFT JOIN sig nu ON nu.cve = k.cve AND nu.source = 'nuclei'
    LEFT JOIN sig ms ON ms.cve = k.cve AND ms.source = 'metasploit'
    WHERE k.date_added BETWEEN DATE '2022-01-01' AND DATE '2024-12-31' AND k.date_added NOT IN ({backfill})
""").fetchall()

cves = [r[0] for r in rows]
yr = np.array([r[1] for r in rows])
y = np.array([r[2] for r in rows], dtype=float)
# A NULL CWE or attack vector makes the IN test NULL; count it as "not in the class".
X = np.nan_to_num(np.array([r[3:] for r in rows], dtype=float))
train, test = yr <= 2023, yr == 2024
mu, sd = X[train].mean(0), X[train].std(0) + 1e-9
Z = np.c_[np.ones(len(X)), (X - mu) / sd]


def fit(Z, y, l2=1.0, steps=5000, lr=0.1):
    w = np.zeros(Z.shape[1])
    for _ in range(steps):
        p = 1 / (1 + np.exp(-Z @ w))
        grad = Z.T @ (p - y) / len(y) + l2 * np.r_[0, w[1:]] / len(y)
        w -= lr * grad
    return w


def auc(score, label):
    order = np.argsort(score)
    ranks = np.empty(len(score))
    ranks[order] = np.arange(1, len(score) + 1)
    pos = label == 1
    return (ranks[pos].sum() - pos.sum() * (pos.sum() + 1) / 2) / (pos.sum() * (~pos).sum())


w = fit(Z[train], y[train])
score = 1 / (1 + np.exp(-Z @ w))
print(f"train n={train.sum()} (base rate {y[train].mean():.1%}) | test 2024 n={test.sum()} (base rate {y[test].mean():.1%})")
print(f"test AUC, model: {auc(score[test], y[test]):.3f} | PoC-before-listing alone: {auc(X[test, 0] + 1e-6 * np.random.default_rng(0).random(test.sum()), y[test]):.3f}")
top = test & (score >= np.quantile(score[test], 0.8))
print(f"test top 20% by model: n={top.sum()} ransomware share {y[top].mean():.1%} | captures {y[top].sum() / y[test].sum():.1%} of 2024 ransomware-tagged")
print("\nstandardized weights (positive = more likely ransomware):")
for name, coef in sorted(zip(FEATURES, w[1:]), key=lambda t: -abs(t[1])):
    print(f"   {name:16} {coef:+.2f}")

sr = {r[0] for r in con.execute("SELECT DISTINCT cve FROM read_csv('data/sources/stopransomware.csv', header=true) WHERE cve IS NOT NULL").fetchall()}
in_sr = np.array([c in sr for c in cves])
print(f"\n#StopRansomware CVEs among these listings: {in_sr.sum()} | their median model percentile: "
      f"{np.median([(score < s).mean() for s in score[in_sr]]):.0%}")
