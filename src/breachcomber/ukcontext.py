"""UK base rates: what kinds of cyber incidents organisations report to the ICO.

The ICO publishes every personal-data breach report it receives since 2019 as an
anonymous CSV (one row per report and data type), in calendar quarters, under the
Open Government Licence v3.0. Counting reports by incident type gives a base rate to
read our own reported initial-access mix against: of UK cyber breach reports, what
share were phishing, ransomware, and so on.

We compute from the ICO file rather than Epoch AI's derived quarterly series
(epoch.ai/data/uk-data-breaches): it is the primary source, it is current, and it
keeps "unauthorised access" (which Epoch leaves out) as its own category. The two
agree on everything else (e.g. 2019-Q1: 697 cyber reports, 379 unauthorised access,
318 in Epoch's series).

Stored in context_series (see supplychain.py):
  ico_cyber_reports   per quarter, breakdown = category below
  ico_reports         per quarter, breakdown "all" (every report) and "cyber"
"""

import csv
import logging
import re
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path

from . import http
from .config import CACHE_DIR

log = logging.getLogger("breachcomber.ukcontext")

PAGE = "https://ico.org.uk/action-weve-taken/complaints-and-concerns-data-sets/data-security-incident-trends/"
CACHE = CACHE_DIR / "ico"
SOURCE = "ICO data security incident trends (Open Government Licence v3.0)"

# ICO "Incident Type" (Incident Category = Cyber) -> our category, in chart order.
CATEGORIES = {
    "phishing": ("Phishing",),
    "ransomware": ("Ransomware",),
    "unauthorised_access": ("Unauthorised access",),
    "malware_brute_force_dos": ("Malware", "Brute Force", "Denial of service"),
    "other_cyber": ("Other cyber incident",),
}
_CATEGORY_OF = {t: c for c, types in CATEGORIES.items() for t in types}


def aggregate(rows: Iterable[dict]) -> tuple[dict[str, Counter], Counter]:
    """(cyber counts per quarter by category, all-report counts per quarter).

    The file repeats each report once per data type, so reports are counted once by
    their BI Reference; each report has a single category, type and quarter."""
    cyber: dict[str, Counter] = defaultdict(Counter)
    every: Counter = Counter()
    seen = set()
    for r in rows:
        ref = r.get("BI Reference") or r.get("﻿BI Reference")
        if ref in seen:
            continue
        seen.add(ref)
        quarter = f"{r['Year']}-Q{r['Quarter'].strip()[-1]}"  # "Qtr 3" -> Q3
        every[quarter] += 1
        if r["Incident Category"] == "Cyber":
            cyber[quarter][_CATEGORY_OF.get(r["Incident Type"], "other_cyber")] += 1
    return cyber, every


def _latest_csv() -> Path:
    """Download the CSV the ICO page currently links (its name changes each quarter);
    fall back to the newest cached copy if the site can't be reached."""
    CACHE.mkdir(parents=True, exist_ok=True)
    try:
        page = http.get(PAGE, min_interval=6).text  # robots.txt asks for a 6s crawl delay
        href = re.search(r'href="([^"]*data-security-incidents?-trends?-download[^"]*\.csv)"', page).group(1)
        path = CACHE / href.rsplit("/", 1)[-1]
        if not path.exists():
            url = href if href.startswith("http") else "https://ico.org.uk" + href
            path.write_bytes(http.get(url, min_interval=6).content)
        return path
    except Exception as e:  # noqa: BLE001 - fall back to the cache
        cached = sorted(CACHE.glob("*trends*.csv"), key=lambda p: p.stat().st_mtime)
        if not cached:
            raise
        log.warning("ICO trends page unavailable (%r); using cached %s", e, cached[-1].name)
        return cached[-1]


def refresh(conn: sqlite3.Connection) -> int:
    path = _latest_csv()
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        cyber, every = aggregate(csv.DictReader(f))
    note = f"From {path.name}; reports counted once each (the file has a row per data type)"
    rows = []
    for quarter, counts in cyber.items():
        rows += [("ico_cyber_reports", quarter, counts[c], "reports", c, SOURCE, PAGE, note) for c in CATEGORIES]
        rows.append(("ico_reports", quarter, sum(counts.values()), "reports", "cyber", SOURCE, PAGE, note))
    rows += [("ico_reports", quarter, n, "reports", "all", SOURCE, PAGE, note) for quarter, n in every.items()]
    conn.executemany("DELETE FROM context_series WHERE series = ?", [("ico_cyber_reports",), ("ico_reports",)])
    conn.executemany(
        """INSERT OR REPLACE INTO context_series (series, period, value, unit, breakdown, source, url, note)
           VALUES (?,?,?,?,?,?,?,?)""",
        rows,
    )
    conn.commit()
    return len(cyber)
