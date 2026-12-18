"""CVE-level view of exploitation: zero-day vs n-day across all known-exploited vulnerabilities.

Breach reports name CVEs mostly for famous (often zero-day) campaigns, so timing
measured on breaches is biased. This module answers the question per
vulnerability instead, from:

  CISA KEV            exploited CVEs with the date CISA added them
  VulnCheck KEV       a larger catalog, with dated public exploitation evidence
                      and dated public exploits (vulncheck_xdb)
  Project Zero ITW    Google Project Zero's "0day In the Wild" sheet
  CVE List V5         publication dates (cveMetadata.datePublished)

A CVE is a zero-day if Project Zero lists it, or if public exploitation evidence
appeared by its publication date (+3 days slack, as in enrich/cve.py); an n-day
if the first evidence came later; unknown without both dates. "First evidence"
is the earliest of VulnCheck's evidence dates and the KEV listing dates (each is
an upper bound on when exploitation became publicly known).
"""

import csv
import io
import json
import logging
import sqlite3
import statistics
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta

import httpx

from . import http
from .config import CACHE_DIR, api_key
from .db import now
from .normalize import iso_date

log = logging.getLogger(__name__)

CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
VULNCHECK_BACKUP = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
P0_SHEET = ("https://docs.google.com/spreadsheets/d/1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY"
            "/export?format=csv&gid=1190662839")  # the sheet's "All" tab
CVELIST_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"

FIRST_YEAR = 2020
ZERO_DAY_SLACK = timedelta(days=3)
VULNCHECK_MAX_AGE = timedelta(hours=20)

SCHEMA = """
CREATE TABLE IF NOT EXISTS vuln_cves (
    cve TEXT PRIMARY KEY,
    published TEXT,               -- CVE List V5 datePublished
    catalogs TEXT NOT NULL,       -- JSON list: cisa, vulncheck, p0
    kev_date_added TEXT,          -- earliest KEV listing (either catalog)
    first_evidence TEXT,          -- earliest public exploitation evidence (incl. KEV listing dates)
    first_xdb TEXT,               -- earliest public exploit (VulnCheck XDB)
    p0_patched TEXT,
    ransomware INTEGER NOT NULL DEFAULT 0,
    vendor TEXT,
    product TEXT,
    timing TEXT,                  -- zero_day | n_day | NULL (unknown)
    basis TEXT,                   -- p0 | evidence_before_publication | evidence_after_publication | retroactive_cve | NULL
    days_to_exploit INTEGER,      -- first_evidence - published (n-days)
    days_to_xdb INTEGER,          -- first_xdb - published
    year INTEGER NOT NULL         -- first-evidence year, else listing / patch year
);
CREATE TABLE IF NOT EXISTS vuln_published (
    cve TEXT PRIMARY KEY,
    published TEXT,               -- NULL when the record is missing or rejected
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vuln_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _d(value) -> date | None:
    s = iso_date(value) if value else None
    return date.fromisoformat(s) if s else None


# --- fetch ---------------------------------------------------------------

def fetch_cisa() -> list[dict]:
    return http.get(CISA_KEV, min_interval=2).json()["vulnerabilities"]


def fetch_vulncheck() -> list[dict]:
    """VulnCheck KEV via the backup endpoint (one zip), cached for VULNCHECK_MAX_AGE."""
    cache = CACHE_DIR / "vulncheck" / "vulncheck-kev.zip"
    fresh = cache.exists() and datetime.now() - datetime.fromtimestamp(cache.stat().st_mtime) < VULNCHECK_MAX_AGE
    if not fresh:
        token = api_key("VULNCHECK_TOKEN")
        if token:
            meta = http.get(VULNCHECK_BACKUP, headers={"Authorization": f"Bearer {token}"}).json()
            # Signed download URL: no auth header, and never logged.
            resp = http.client().get(meta["data"][0]["url"], timeout=300)
            resp.raise_for_status()
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(resp.content)
        elif cache.exists():
            log.warning("vulns: no VulnCheck token; using the cached (stale) VulnCheck KEV export")
        else:
            # Optional catalog: CISA KEV and Project Zero still classify without it.
            log.warning("vulns: no VulnCheck token; using CISA KEV and Project Zero only")
            return []
    with zipfile.ZipFile(cache) as z:
        name = next(n for n in z.namelist() if n.endswith(".json"))
        return json.loads(z.read(name))


def fetch_p0() -> list[dict]:
    text = http.get(P0_SHEET, min_interval=2).text
    (CACHE_DIR / "p0").mkdir(parents=True, exist_ok=True)
    (CACHE_DIR / "p0" / "all.csv").write_text(text)
    return [r for r in csv.DictReader(io.StringIO(text)) if (r.get("CVE") or "").startswith("CVE-")]


def _cvelist_url(cve: str) -> str:
    _, year, num = cve.split("-")
    return CVELIST_RAW.format(year=year, bucket=f"{num[:-3]}xxx", cve=cve)


def _fetch_published(client: httpx.Client, cve: str) -> str | None:
    for attempt in range(3):
        try:
            resp = client.get(_cvelist_url(cve))
        except httpx.TransportError:
            continue
        if resp.status_code == 404:
            return None
        if resp.status_code == 200:
            return iso_date(resp.json().get("cveMetadata", {}).get("datePublished"))
    raise RuntimeError(f"CVE List fetch failed for {cve}")


def refresh_published(conn: sqlite3.Connection, cves: set[str], workers: int = 8) -> int:
    """Fill vuln_published for CVEs not yet looked up (publication dates don't change)."""
    known = {r[0] for r in conn.execute("SELECT cve FROM vuln_published")}
    # Reuse dates already fetched for breach CVEs (NVD publication via VulnCheck).
    for cve, pub in conn.execute("SELECT cve, published FROM cve_intel WHERE published IS NOT NULL"):
        if cve in cves and cve not in known:
            conn.execute("INSERT OR IGNORE INTO vuln_published VALUES (?, ?, ?)", (cve, pub, now()))
            known.add(cve)
    todo = sorted(cves - known)
    if not todo:
        return 0
    log.info("vulns: fetching publication dates for %d CVEs from CVE List V5", len(todo))
    with httpx.Client(headers={"User-Agent": http.USER_AGENT}, timeout=30, follow_redirects=True) as client, \
            ThreadPoolExecutor(max_workers=workers) as pool:
        for i, (cve, pub) in enumerate(zip(todo, pool.map(lambda c: _fetch_published(client, c), todo)), 1):
            conn.execute("INSERT OR REPLACE INTO vuln_published VALUES (?, ?, ?)", (cve, pub, now()))
            if i % 500 == 0:
                conn.commit()
                log.info("vulns: %d/%d publication dates", i, len(todo))
    conn.commit()
    return len(todo)


# --- classify ------------------------------------------------------------

def classify(published: date | None, first_evidence: date | None, in_p0: bool,
             id_year: int | None = None) -> tuple[str | None, str | None]:
    """(timing, basis) for one exploited CVE.

    A CVE published two or more years after its ID year was assigned
    retroactively (often to an old, long-patched bug), so its publication date
    says nothing about disclosure: evidence before it proves no zero-day, though
    evidence after it still means exploitation followed public disclosure."""
    if in_p0:
        return "zero_day", "p0"
    if published and first_evidence:
        if first_evidence <= published + ZERO_DAY_SLACK:
            if id_year is not None and published.year - id_year >= 2:
                return None, "retroactive_cve"
            return "zero_day", "evidence_before_publication"
        return "n_day", "evidence_after_publication"
    return None, None


def merge(cisa: list[dict], vulncheck: list[dict], p0: list[dict]) -> dict[str, dict]:
    """One row per CVE from the three catalogs (publication dates filled in later)."""
    rows: dict[str, dict] = defaultdict(lambda: {"catalogs": set(), "evidence": [], "kev": [], "xdb": [],
                                                  "ransomware": False, "vendor": None, "product": None,
                                                  "p0_patched": None})
    for v in cisa:
        r = rows[v["cveID"].upper()]
        r["catalogs"].add("cisa")
        r["kev"].append(_d(v.get("dateAdded")))
        r["ransomware"] |= v.get("knownRansomwareCampaignUse") == "Known"
        r["vendor"] = r["vendor"] or v.get("vendorProject")
        r["product"] = r["product"] or v.get("product")
    for v in vulncheck:
        for cve in v.get("cve") or []:
            r = rows[cve.upper()]
            r["catalogs"].add("vulncheck")
            r["kev"] += [_d(v.get("date_added")), _d(v.get("cisa_date_added"))]
            r["evidence"] += [_d(e.get("date_added")) for e in v.get("vulncheck_reported_exploitation") or []]
            r["xdb"] += [_d(x.get("date_added")) for x in v.get("vulncheck_xdb") or []]
            r["ransomware"] |= v.get("knownRansomwareCampaignUse") == "Known"
            r["vendor"] = r["vendor"] or v.get("vendorProject")
            r["product"] = r["product"] or v.get("product")
    for v in p0:
        r = rows[v["CVE"].strip().upper()]
        r["catalogs"].add("p0")
        r["p0_patched"] = _d(v.get("Date Patched")) or r["p0_patched"]
        r["vendor"] = r["vendor"] or v.get("Vendor")
        r["product"] = r["product"] or v.get("Product")
    return rows


def _in_scope(cve: str, r: dict) -> bool:
    if int(cve.split("-")[1]) >= FIRST_YEAR:
        return True
    dates = [d for d in r["kev"] + [r["p0_patched"]] if d]
    return bool(dates) and min(dates).year >= FIRST_YEAR


def build_rows(merged: dict[str, dict], published: dict[str, str | None]) -> list[tuple]:
    out = []
    for cve, r in merged.items():
        if not _in_scope(cve, r):
            continue
        pub = _d(published.get(cve))
        kev = min((d for d in r["kev"] if d), default=None)
        first_ev = min((d for d in r["evidence"] + r["kev"] if d), default=None)
        first_xdb = min((d for d in r["xdb"] if d), default=None)
        timing, basis = classify(pub, first_ev, "p0" in r["catalogs"], int(cve.split("-")[1]))
        year = (first_ev or kev or r["p0_patched"] or pub).year if (first_ev or kev or r["p0_patched"] or pub) else None
        if year is None or year < FIRST_YEAR:
            continue
        out.append((
            cve, pub and pub.isoformat(), json.dumps(sorted(r["catalogs"])), kev and kev.isoformat(),
            first_ev and first_ev.isoformat(), first_xdb and first_xdb.isoformat(),
            r["p0_patched"] and r["p0_patched"].isoformat(), int(r["ransomware"]), r["vendor"], r["product"],
            timing, basis, (first_ev - pub).days if timing == "n_day" else None,
            (first_xdb - pub).days if first_xdb and pub else None, year,
        ))
    return out


def refresh(conn: sqlite3.Connection) -> int:
    """Rebuild vuln_cves from the three catalogs. Returns the number of CVEs."""
    conn.executescript(SCHEMA)
    cisa, vulncheck, p0 = fetch_cisa(), fetch_vulncheck(), fetch_p0()
    merged = merge(cisa, vulncheck, p0)
    scoped = {cve for cve, r in merged.items() if _in_scope(cve, r)}
    refresh_published(conn, scoped)
    published = dict(conn.execute("SELECT cve, published FROM vuln_published"))
    rows = build_rows(merged, published)
    conn.execute("DELETE FROM vuln_cves")
    conn.executemany(f"INSERT INTO vuln_cves VALUES ({','.join('?' * 15)})", rows)
    for key, value in {"updated_at": now(), "cisa_kev": len(cisa), "vulncheck_kev": len(vulncheck),
                       "p0_itw": len(p0)}.items():
        conn.execute("INSERT OR REPLACE INTO vuln_meta VALUES (?, ?)", (key, str(value)))
    conn.commit()
    return len(rows)


# --- summary -------------------------------------------------------------

def _built(conn: sqlite3.Connection) -> bool:
    """Whether `refresh` has run; readers (the read-only web API) mustn't create tables."""
    return conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'vuln_cves'").fetchone() is not None


def summary(conn: sqlite3.Connection, year_from: int | None = None, year_to: int | None = None) -> dict:
    if not _built(conn):
        return summary(_EMPTY, year_from, year_to)
    rows = conn.execute(
        "SELECT * FROM vuln_cves WHERE (? IS NULL OR year >= ?) AND (? IS NULL OR year <= ?)",
        (year_from, year_from, year_to, year_to),
    ).fetchall()
    by_year: dict[int, list] = defaultdict(list)
    for r in rows:
        by_year[r["year"]].append(r)
    years = []
    for y in sorted(by_year):
        rs = by_year[y]
        lags = [r["days_to_exploit"] for r in rs if r["days_to_exploit"] is not None]
        xdb = [r["days_to_xdb"] for r in rs if r["days_to_xdb"] is not None and r["days_to_xdb"] >= 0]
        years.append({
            "year": y,
            "zero_day": sum(r["timing"] == "zero_day" for r in rs),
            "n_day": sum(r["timing"] == "n_day" for r in rs),
            "unknown": sum(r["timing"] is None for r in rs),
            "p0": sum(1 for r in rs if r["p0_patched"]),
            "cisa": sum("cisa" in json.loads(r["catalogs"]) for r in rs),
            "zero_day_by_evidence": sum(r["basis"] == "evidence_before_publication" for r in rs),
            "median_days_to_exploit": statistics.median(lags) if lags else None,
            "median_days_to_public_exploit": statistics.median(xdb) if xdb else None,
            "ransomware_share": round(sum(r["ransomware"] for r in rs) / len(rs), 3),
            "total": len(rs),
        })
    meta = dict(conn.execute("SELECT key, value FROM vuln_meta").fetchall())
    return {"years": years, "catalogs": {k: int(meta[k]) for k in ("cisa_kev", "vulncheck_kev", "p0_itw") if k in meta},
            "updated_at": meta.get("updated_at")}


def recent(conn: sqlite3.Connection, timing: str | None = None, limit: int = 50) -> list[dict]:
    if not _built(conn):
        return []
    rows = conn.execute(
        """SELECT * FROM vuln_cves WHERE (? IS NULL OR coalesce(timing, 'unknown') = ?)
           ORDER BY coalesce(first_evidence, kev_date_added, p0_patched) DESC LIMIT ?""",
        (timing, timing, limit),
    ).fetchall()
    return [{**dict(r), "catalogs": json.loads(r["catalogs"])} for r in rows]


# An in-memory database with the empty schema, so summary() has one shape whether or not
# the tables exist yet.
_EMPTY = sqlite3.connect(":memory:", check_same_thread=False)
_EMPTY.row_factory = sqlite3.Row
_EMPTY.executescript(SCHEMA)
