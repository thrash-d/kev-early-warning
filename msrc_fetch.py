"""Download MSRC CVRF security update documents from 2017 on into data/sources/msrc/, one JSON file per month."""
import json
import urllib.request
from pathlib import Path

OUT = Path(__file__).parent / "data" / "sources" / "msrc"
API = "https://api.msrc.microsoft.com/cvrf/v3.0/"


def get(url):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    ids = [u["ID"] for u in json.loads(get(API + "updates"))["value"] if u["ID"][:4] >= "2017"]
    for i in ids:
        f = OUT / f"{i}.json"
        if not f.exists():
            f.write_bytes(get(API + "cvrf/" + i))
    print("msrc documents:", len(ids))
