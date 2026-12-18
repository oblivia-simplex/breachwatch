"""Add outlet provenance (outlet_country, outlet_affiliation) to stored news and
GDELT records that lack it, recomputing their content hash as an ingest would.

Changed records are re-extracted by the rules on the next `extract`, and by the
LLM on its next run (their llm_hash no longer matches). Idempotent; safe to
re-run, e.g. after a GDELT backfill that was started before the fields existed.

    uv run python scripts/backfill_outlets.py [--dry-run]
"""

import json
import sqlite3
import sys
import time
from urllib.parse import urlsplit

from breachcomber import db
from breachcomber.models import RawRecord
from breachcomber.sources.gdelt import outlet_fields
from breachcomber.sources.news_rss import FEEDS

FEED_OUTLET = {f.key: {"outlet_country": f.country, "outlet_affiliation": f.affiliation} for f in FEEDS}
UNKNOWN = {"outlet_country": "unknown", "outlet_affiliation": "unknown"}


def fields(source: str, payload: dict, url: str | None) -> dict:
    if source == "news":
        return FEED_OUTLET.get(payload.get("feed"), UNKNOWN)
    return outlet_fields(payload.get("domain") or urlsplit(url or "").hostname)


def main(dry_run: bool) -> None:
    conn = db.connect()
    conn.execute("PRAGMA busy_timeout = 30000")
    rows = conn.execute("SELECT id, source, url, body, payload, content_hash, llm_hash FROM source_records "
                        "WHERE source IN ('news', 'gdelt')").fetchall()
    stats: dict[str, int] = {}
    updates = []
    for r in rows:
        payload = json.loads(r["payload"])
        want = fields(r["source"], payload, r["url"])
        if all(payload.get(k) == v for k, v in want.items()):
            continue
        payload.update(want)
        h = db._hash(RawRecord(source_key="", payload=payload, body=r["body"]))
        updates.append((json.dumps(payload, default=str), h, r["id"]))
        key = f"{r['source']}:{'llm_done' if r['llm_hash'] else 'no_llm'}"
        stats[key] = stats.get(key, 0) + 1
    print(f"{len(rows)} records, {len(updates)} to update: {stats}")
    if dry_run:
        return
    for i in range(0, len(updates), 200):
        for attempt in range(60):
            try:
                conn.executemany("UPDATE source_records SET payload = ?, content_hash = ? WHERE id = ?",
                                 updates[i:i + 200])
                conn.commit()
                break
            except sqlite3.OperationalError as e:
                if "locked" not in str(e):
                    raise
                conn.rollback()
                time.sleep(5)
        else:
            sys.exit("database stayed locked")
    print("done")


if __name__ == "__main__":
    main("--dry-run" in sys.argv)
