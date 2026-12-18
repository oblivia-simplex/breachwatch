"""Maryland Attorney General: security breach notices.

The AG's "Security Breach Notices" page is filled in the browser from one
SharePoint list per year ("Security-Breach-Notices-2024", ...) through the site's
own REST endpoint, which this reads directly. Each item gives the organization,
date received, case number (also the notice letter's file name), Maryland
residents affected, the information breached and how the breach occurred (e.g.
"Ransomware attack", "Unauthorized access to an employee email account"). Those two
descriptions become the body; the letters (often 1 MB+ scans) are linked, not
fetched. Counts cover Maryland residents only.

Coverage: 1,774 notices for 2024; 2025 stops in March (257 items) and there is no
2026 list yet as of Dec 2026 -- the office posts in batches. Missing years 404
and are skipped, so new lists are picked up when they appear.

Access: oag.maryland.gov has no robots.txt (404); the page itself calls this
endpoint, with no login. The plain Breachcomber user agent is served.
"""

import re
from datetime import date
from urllib.parse import quote

import httpx

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .manual_files import data_types
from .notice_letters import count, mdy

SITE = "https://oag.maryland.gov"
PAGE = f"{SITE}/resources-info/Pages/security-breach-notices.aspx"
FIRST_YEAR = 2020
_FIELDS = {
    "Title": "name", "Date_x0020_Received": "received_raw", "Case_x0020_No_x002e_": "case_file",
    "No_x0020_of_x0020_Maryland_x0020": "affected_raw", "Information_x0020_Breached": "information",
    "How_x0020_Breach_x0020_Occurred": "how",
}


def list_url(year: int) -> str:
    return f"{SITE}/resources-info/_api/web/lists/getbytitle('Security-Breach-Notices-{year}')/items"


def letter_url(year: int, case_file: str | None) -> str | None:
    if not case_file:
        return None
    return f"{SITE}/resources-info/SBN%20Documents/{year}/{quote(case_file.strip())}"


def parse_items(items: list[dict], year: int) -> list[dict]:
    rows = []
    for it in items:
        r = {key: (it.get(field) or "").strip() for field, key in _FIELDS.items()}
        r["name"] = r["name"].rstrip(",")
        r["item_id"] = it.get("Id") or it.get("ID")
        r["year"] = year
        r["received"] = mdy(r["received_raw"])
        r["maryland_affected"] = count(r["affected_raw"])
        r["letter_url"] = letter_url(year, r["case_file"])
        rows.append(r)
    return rows


def fetch_year(year: int) -> list[dict]:
    try:
        resp = http.get(list_url(year), min_interval=2, retries=2,
                        params={"$top": 5000, "$select": ",".join(["Id", *_FIELDS])},
                        headers={"Accept": "application/json;odata=nometadata"})
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:  # that year's list isn't published (yet)
            return []
        raise
    return parse_items(resp.json().get("value", []), year)


class MarylandAG(Source):
    name = "md_ag"
    description = "Maryland AG security breach notices (with how each breach occurred)"
    narrative = True  # the body is the office's summary of how the breach happened

    def fetch(self, since):
        cutoff = since or START_DATE
        for year in range(max(FIRST_YEAR, int(cutoff[:4]) - 1), date.today().year + 1):
            for r in fetch_year(year):
                if not r["name"] or not r["received"] or r["received"] < cutoff:
                    continue
                body = "\n".join(filter(None, [
                    r["how"] and f"How the breach occurred: {r['how']}",
                    r["information"] and f"Information breached: {r['information']}",
                ]))
                yield RawRecord(
                    # A case file is sometimes shared by several items (one letter, several
                    # organizations); the list item id is unique within a year's list.
                    source_key=f"{year}|{r['item_id']}",
                    payload=r,
                    org_name=r["name"],
                    reported_date=r["received"],
                    url=r["letter_url"] or PAGE,
                    title=f"{r['name']} notified Maryland residents of a breach",
                    body=body or None,
                )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified Maryland AG")]
        if (n := p.get("maryland_affected")) and n > 0:
            facts.append(structured("records_affected", n, 0.9, qualifier="US-MD",
                                    evidence=f"Maryland residents affected: {p['affected_raw']}"))
        how = p.get("how") or ""
        ev = f"Maryland AG: how breach occurred: {how}"
        if re.search(r"ransomware", how, re.I):
            facts.append(structured("attack_type", "ransomware", 0.85, evidence=ev))
        if re.search(r"phish", how, re.I):
            facts.append(structured("initial_access", "phishing", 0.8, evidence=ev))
        info = p.get("information") or ""
        for slug in data_types(info):
            facts.append(structured("data_type", slug, 0.8, evidence=f"Information breached: {info}"))
        return facts
