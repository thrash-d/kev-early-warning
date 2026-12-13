"""Load EPSS, KEV, and NVD raw files into data/kev.duckdb."""
import csv
import gzip
import json
import re
from pathlib import Path

import duckdb

ROOT = Path(__file__).parent
DATA = ROOT / "data"
DB = DATA / "kev.duckdb"
EPSS_V1_LABEL = "v2021.04.14"


def epss_files():
    rows = []
    for f in sorted((DATA / "epss").glob("epss_scores-*.csv.gz")):
        day = re.search(r"(\d{4}-\d{2}-\d{2})", f.name).group(1)
        with gzip.open(f, "rt") as fh:
            first = fh.readline().strip()
            second = fh.readline().strip()
        if first.startswith("#"):
            model = re.search(r"model_version:([^,]+)", first).group(1)
            fmt, header = "comment", second
        else:
            model, fmt, header = None, "plain", first
        rows.append((f.as_posix(), day, model, fmt, "percentile" in header))
    return rows


def load_epss(con):
    con.execute("CREATE TABLE epss_files (path VARCHAR, day DATE, model VARCHAR, fmt VARCHAR, has_pct BOOLEAN)")
    con.executemany("INSERT INTO epss_files VALUES (?, ?, ?, ?, ?)", epss_files())
    # Headerless files predate the first model_version header; label them by order.
    con.execute(f"""
        UPDATE epss_files SET model = '{EPSS_V1_LABEL}'
        WHERE model IS NULL AND day < (SELECT min(day) FROM epss_files WHERE model IS NOT NULL)
    """)
    unlabeled = con.execute("SELECT count(*) FROM epss_files WHERE model IS NULL").fetchone()[0]
    assert unlabeled == 0, f"{unlabeled} headerless files after the first labeled file"

    con.execute("CREATE TABLE epss (day DATE, cve VARCHAR, epss DOUBLE, percentile DOUBLE)")
    groups = [("plain", False, 0), ("plain", True, 0), ("comment", True, 1)]
    for fmt, has_pct, skip in groups:
        paths = [r[0] for r in con.execute(
            "SELECT path FROM epss_files WHERE fmt = ? AND has_pct = ? ORDER BY day", [fmt, has_pct]).fetchall()]
        if not paths:
            continue
        cols = {"cve": "VARCHAR", "epss": "DOUBLE"}
        if has_pct:
            cols["percentile"] = "DOUBLE"
        pct = "percentile" if has_pct else "NULL"
        con.execute(f"""
            INSERT INTO epss
            SELECT strptime(regexp_extract(filename, '(\\d{{4}}-\\d{{2}}-\\d{{2}})', 1), '%Y-%m-%d')::DATE,
                   cve, epss, {pct}
            FROM read_csv(?, skip={skip}, header=true, columns={cols!r}, filename=true)
        """, [paths])
        print(f"epss {fmt} pct={has_pct}: {len(paths)} files")


def load_kev(con):
    con.execute(f"""
        CREATE TABLE kev AS
        SELECT v.cveID AS cve, v.vendorProject AS vendor, v.product, v.vulnerabilityName AS name,
               v.dateAdded::DATE AS date_added, v.dueDate::DATE AS due_date,
               v.knownRansomwareCampaignUse AS ransomware, v.cwes
        FROM (SELECT unnest(vulnerabilities) AS v FROM read_json('{(DATA / "kev.json").as_posix()}'))
    """)


def first(items, default=None):
    return items[0] if items else default


def nvd_rows(files=None, description=False):
    """One tuple per CVE in the NVD 2.0 feeds; description=True appends the English description."""
    for f in files or sorted((DATA / "nvd").glob("nvdcve-2.0-*.json.gz")):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            doc = json.load(fh)
        for item in doc["vulnerabilities"]:
            c = item["cve"]
            m = c.get("metrics", {})
            v31 = first(m.get("cvssMetricV31", []) or m.get("cvssMetricV30", []), {}).get("cvssData", {})
            v40 = first(m.get("cvssMetricV40", []), {}).get("cvssData", {})
            cwe = next((d["value"] for w in c.get("weaknesses", []) for d in w["description"]
                        if d["value"].startswith("CWE-")), None)
            cpe = next((mt["criteria"] for cfg in c.get("configurations", []) for n in cfg["nodes"]
                        for mt in n["cpeMatch"] if mt.get("vulnerable")), None)
            parts = cpe.split(":") if cpe else []
            row = (c["id"], c["published"][:10], c.get("vulnStatus"),
                   v31.get("baseScore"), v31.get("attackVector"), v40.get("baseScore"), cwe,
                   parts[3] if len(parts) > 4 else None, parts[4] if len(parts) > 4 else None)
            if description:
                row += (next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), ""),)
            yield row


def load_nvd(con):
    tmp = DATA / "nvd_flat.csv"
    with open(tmp, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "published", "status", "cvss31", "attack_vector", "cvss40", "cwe", "cpe_vendor", "cpe_product"])
        w.writerows(nvd_rows())
    con.execute(f"CREATE TABLE nvd AS SELECT * FROM read_csv('{tmp.as_posix()}', header=true, quote='\"', escape='\"')")
    tmp.unlink()


def sanity(con):
    con.execute("SET enable_progress_bar = false")
    q = lambda sql: con.execute(sql).fetchall()
    print("model eras:", q("SELECT model, min(day), max(day), count(*) FROM epss_files GROUP BY 1 ORDER BY 2"))
    print("rows/day:", q("SELECT min(n), median(n), max(n), sum(n) FROM (SELECT day, count(*) n FROM epss GROUP BY 1)"))
    print("missing days:", q("""
        SELECT d::DATE FROM range(DATE '2021-04-14', (SELECT max(day) FROM epss) + 1, INTERVAL 1 DAY) t(d)
        WHERE d::DATE NOT IN (SELECT DISTINCT day FROM epss) ORDER BY 1"""))
    # A global GROUP BY over every (day, cve) exhausts temp space; rows are stored in day order, so check each day alone.
    days = [d for (d,) in q("SELECT DISTINCT day FROM epss ORDER BY 1")]
    dups = sum(con.execute("SELECT count(*) - count(DISTINCT cve) FROM epss WHERE day = ?", [d]).fetchone()[0] for d in days)
    print("dup (day,cve):", dups)
    print("epss out of [0,1]:", q("SELECT count(*) FROM epss WHERE epss < 0 OR epss > 1 OR epss IS NULL"))
    print("kev rows / in epss / in nvd:", q("""
        SELECT count(*), count(*) FILTER (cve IN (SELECT DISTINCT cve FROM epss)),
               count(*) FILTER (cve IN (SELECT cve FROM nvd)) FROM kev"""))
    print("kev top add days:", q("SELECT date_added, count(*) FROM kev GROUP BY 1 ORDER BY 2 DESC LIMIT 4"))
    print("nvd rows:", q("SELECT count(*), min(published), max(published) FROM nvd"))


if __name__ == "__main__":
    DB.unlink(missing_ok=True)
    con = duckdb.connect(str(DB), config={"TimeZone": "UTC"})
    load_epss(con)
    load_kev(con)
    load_nvd(con)
    sanity(con)
    con.close()
