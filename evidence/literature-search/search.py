"""Repeat a bounded title-level scoping search; retain ranks and DOI metadata."""
import concurrent.futures
import datetime
import json
from pathlib import Path
import urllib.parse
import urllib.request

QUERIES = [
    "secure data deletion persistent media cryptographic erasure",
    "proactive secret sharing asynchronous dynamic committees",
    "rollback integrity storage protection confidential cloud snapshots",
    "consistent broadcast Byzantine authenticated private channels",
]
def fetch(task):
    db, q = task
    api, params = (
        ("https://api.crossref.org/works", {"query.bibliographic":q,"rows":6})
        if db == "Crossref" else
        ("https://api.openalex.org/works", {"search":q,"per_page":6})
    )
    url = api + "?" + urllib.parse.urlencode(params)
    result = {"db":db, "query":q, "url":url, "hits":[]}
    try:
        with urllib.request.urlopen(url, timeout=22) as res:
            raw = json.load(res)
        rows = raw["message"]["items"] if db == "Crossref" else raw["results"]
        for rank, item in enumerate(rows, 1):
            title = (item.get("title") or [""])[0] if db == "Crossref" else item.get("display_name","")
            doi = (item.get("DOI") or item.get("doi") or "").lower().removeprefix("https://doi.org/")
            result["hits"].append(dict(rank=rank,title=title,doi=doi))
    except Exception as err:
        result["error"] = str(err)
    return result

if __name__ == "__main__":
    import sys
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        records=list(pool.map(fetch, [(db,q) for db in ("Crossref","OpenAlex") for q in QUERIES]))
    keys={h["doi"] or h["title"].casefold() for r in records for h in r["hits"]}
    data=dict(retrieved_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              method="First six records per query and index. DOI deduplication with title fallback. Discovery search only.",
              hits=sum(len(r["hits"]) for r in records), unique=len(keys),queries=records)
    target=Path(sys.argv[1])
    with target.open("x",encoding="utf-8") as fp:
        json.dump(data,fp,indent=2,ensure_ascii=False)
    print(data["hits"], data["unique"], [r.get("error") for r in records])
