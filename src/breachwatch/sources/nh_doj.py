"""New Hampshire Department of Justice: security breach notifications.

The "Security Breach Notifications" page
(https://www.doj.nh.gov/citizens/consumer-protection-antitrust-bureau/security-breach-notifications)
is a document list filled in the browser from the site's own JSON endpoint,
/content/api/documents, filtered to the "Breaches" document category (2146). Each
document is one notice: the organization as its title, the date posted (the
letter's date) and the letter PDF on mm.nh.gov. About 1,100-1,200 notices a year
(1,209 in 2024, 1,135 in 2025, 1,164 in 2026 to mid-December).

Letters to the NH AG are usually the law firm's cover letter plus the consumer
notice; their text is the body, and the count of New Hampshire residents and
the breach window are read from it where stated. Letters are fetched only for
notices from LETTERS_FROM on, which bounds a full backfill (10,000+ notices back
to 2006) to the period the dashboard covers.

Access: www.doj.nh.gov robots.txt allows all agents except admin/search/user
paths (/content/api/ is not disallowed); mm.nh.gov has no robots.txt. The plain
Breachcomber user agent is served.
"""

import re

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import letter_text, window_from_letter

SITE = "https://www.doj.nh.gov"
PAGE = f"{SITE}/citizens/consumer-protection-antitrust-bureau/security-breach-notifications"
API = f"{SITE}/content/api/documents"
CATEGORY = "2146"  # "Breaches"
PAGE_SIZE = 100
LETTERS_FROM = "2024-01-01"
INTERVAL = 2.0

# "affected 12 New Hampshire residents", "one (1) New Hampshire resident", "1,204 NH residents".
# The lookbehind skips the AG's own address ("Concord, NH 03301 Dear New Hampshire ...").
_RESIDENTS = re.compile(
    r"(?<!NH )(?:\b(\d[\d,]*)|\((\d[\d,]*)\))\s+(?:[A-Za-z-]+\s+){0,2}?(?:New\s+Hampshire|NH)\s+"
    r"(?:residents?|individuals?|persons?)\b", re.I)


def params(page: int) -> dict:
    return {"q": f"@field_document_category|=|{CATEGORY}", "textsearch": "",
            "sort": "field_date_posted|desc|ALLOW_NULLS", "iterate_nodes": "true",
            "filter_mode": "inclusive", "type": "document", "page": page, "size": PAGE_SIZE}


def _first(v):
    return v[0] if isinstance(v, list) and v else (v if isinstance(v, str) else None)


def parse_page(data: dict) -> list[dict]:
    rows = []
    for item in data.get("data") or []:
        f = item.get("fields") or {}
        doc = f.get("field_document_file") or {}
        url = doc.get("uri") if isinstance(doc, dict) else None
        if not url:
            m = re.search(r"href='([^']+\.pdf)'", item.get("list_content") or "")
            url = m.group(1) if m else None
        rows.append({
            "nid": str(item.get("id") or _first(f.get("nid")) or ""),
            "name": (item.get("title") or _first(f.get("title")) or "").strip().rstrip(","),
            "posted": _first(f.get("field_date_posted")),
            "letter_url": url,
        })
    return rows


def nh_residents(text: str) -> tuple[int, str] | None:
    """(count, quote) for the first "<n> New Hampshire residents" in a letter."""
    for m in _RESIDENTS.finditer(text or ""):
        n = int((m[1] or m[2]).replace(",", ""))
        if 0 < n < 2_000_000:  # NH has ~1.4M people; anything larger is a misread
            return n, " ".join(text[max(0, m.start() - 60): m.end() + 20].split())
    return None


class NewHampshireDOJ(Source):
    name = "nh_doj"
    description = "New Hampshire DOJ security breach notifications (with notice letters)"
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        page, last = 1, 1
        while page <= last:
            data = http.get(API, params=params(page), min_interval=INTERVAL).json()
            last = int(data.get("last_page") or 1)
            rows = parse_page(data)
            for r in rows:
                if not r["name"] or not r["posted"] or r["posted"] < cutoff:
                    continue
                yield self._record(r)
            if not rows or all(r["posted"] and r["posted"] < cutoff for r in rows):
                return  # newest first: the rest are older
            page += 1

    def _record(self, r: dict) -> RawRecord:
        text = ""
        if r["letter_url"] and r["posted"] >= LETTERS_FROM:
            text = letter_text(r["letter_url"], "nh_doj", min_interval=INTERVAL)
        window = window_from_letter(text, r["posted"])
        residents = nh_residents(text)
        return RawRecord(
            source_key=r["nid"] or f"{r['name']}|{r['posted']}",
            payload={**r, "letter_window": window,
                     "nh_residents": residents[0] if residents else None,
                     "nh_residents_quote": residents[1] if residents else None},
            org_name=r["name"],
            event_date=window[0] if window else None,
            reported_date=r["posted"],
            url=r["letter_url"] or PAGE,
            title=f"{r['name']} notified New Hampshire residents of a breach",
            body=text or None,
        )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified New Hampshire DOJ")]
        if n := p.get("nh_residents"):
            facts.append(structured("records_affected", n, 0.75, qualifier="US-NH",
                                    evidence=p.get("nh_residents_quote")))
        return facts
