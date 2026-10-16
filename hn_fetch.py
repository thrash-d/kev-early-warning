"""Fetch every Hacker News story and comment mentioning a CVE ID, day by day, via the public Algolia API."""
import json
import re
import time
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

OUT = Path("data/sources/hn")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
API = "https://hn.algolia.com/api/v1/search_by_date?query=CVE&hitsPerPage=1000&numericFilters=created_at_i>={},created_at_i<{}"


def fetch_window(start, end):
    """Hits between two Unix times. Algolia returns at most 1000 per query, so a fuller window is halved."""
    with urllib.request.urlopen(API.format(start, end), timeout=30) as resp:
        data = json.load(resp)
    if data["nbHits"] > 1000 and end - start > 60:
        mid = (start + end) // 2
        return fetch_window(start, mid) + fetch_window(mid, end)
    return data["hits"]


def fetch_day(day):
    start = int(datetime(day.year, day.month, day.day, tzinfo=timezone.utc).timestamp())
    for hit in fetch_window(start, start + 86400):
        text = " ".join(str(hit.get(k) or "") for k in ("title", "story_text", "comment_text", "url"))
        for cve in {m.upper() for m in CVE_RE.findall(text)}:
            yield {"cve": cve, "created_at": hit["created_at"], "id": hit["objectID"],
                   "type": "story" if hit.get("title") else "comment"}


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    day = date(2021, 4, 14)
    while day <= date(2026, 10, 14):
        f = OUT / f"{day}.jsonl"
        if not f.exists():
            for _ in range(3):
                try:
                    rows = list(fetch_day(day))
                    break
                except (OSError, ValueError) as e:
                    print(f"{day}: retry after {e}")
                    time.sleep(5)
            else:
                rows = None
            if rows is not None:
                f.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            time.sleep(0.4)
        day += timedelta(days=1)
    print("done", len(list(OUT.glob("*.jsonl"))), "days")
