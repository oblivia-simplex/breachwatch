"""SEC 8-K cybersecurity incident disclosures.

Since 2023-12-18, public companies must disclose material cybersecurity
incidents under Item 1.05 of Form 8-K (amendments on 8-K/A). After SEC
guidance in May 2024 many companies instead disclose non-material incidents
under Item 8.01, so we also collect 8.01 filings that mention a
cybersecurity incident.

Filings are listed with EDGAR full-text search and the primary document is
fetched for the narrative. EDGAR requires a User-Agent with contact details,
so this source is disabled unless BREACHCOMBER_CONTACT is set.
"""

import re
from collections.abc import Iterator
from datetime import date, timedelta

from bs4 import BeautifulSoup

from .. import config, http
from ..models import Fact, RawRecord
from .base import Source, structured

SEARCH = "https://efts.sec.gov/LatestSearch/rest/search-index"
ARCHIVES = "https://www.sec.gov/Archives/edgar/data"
ITEM_105_START = "2023-12-18"
MAX_BODY = 20_000

# (query, item that must be among the filing's items, earliest date)
QUERIES = (
    ('"Item 1.05"', "1.05", ITEM_105_START),
    ('"cybersecurity incident"', "8.01", None),
)

_US_STATES = set(
    "AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY "
    "NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY PR".split()
)


def _headers() -> dict[str, str]:
    return {"User-Agent": f"Breachcomber/0.1 {config.SEC_CONTACT}"}


def sector_from_sic(sic) -> str | None:
    try:
        code = int(sic)
    except TypeError, ValueError:
        return None
    major = code // 100
    if 7370 <= code <= 7379:
        return "technology"
    if 6500 <= code < 6600:
        return "construction_real_estate"
    for lo, hi, sector in (
        (1, 9, "other"), (10, 14, "energy"), (15, 17, "construction_real_estate"),
        (20, 39, "manufacturing"), (40, 47, "transportation"), (48, 48, "telecom"),
        (49, 49, "energy"), (50, 59, "retail"), (60, 67, "finance"), (70, 70, "hospitality"),
        (73, 73, "technology"), (78, 79, "media"), (80, 80, "healthcare"), (81, 81, "legal_professional"),
        (82, 82, "education"), (83, 87, "other"), (91, 99, "government"),
    ):
        if lo <= major <= hi:
            return sector
    return None


def company_name(display_name: str) -> str:
    """'Acme Corp  (ACME)  (CIK 0000123456)' -> 'Acme Corp'."""
    return re.sub(r"\s*\((?:CIK [^)]*|[A-Z0-9.,\- ]{1,20})\)", "", display_name).strip()


def windows(start: str, end: str, days: int = 90) -> Iterator[tuple[str, str]]:
    """Date ranges small enough to stay under EDGAR's 10,000-hit cap."""
    lo, hi = date.fromisoformat(start), date.fromisoformat(end)
    while lo <= hi:
        top = min(lo + timedelta(days=days - 1), hi)
        yield lo.isoformat(), top.isoformat()
        lo = top + timedelta(days=1)


def search(query: str, start: str, end: str) -> Iterator[dict]:
    offset = 0
    while True:
        resp = http.get(SEARCH, min_interval=0.25, headers=_headers(), params={
            "q": query, "forms": "8-K,8-K/A", "dateRange": "custom",
            "startdt": start, "enddt": end, "from": offset,
        }).json()
        hits = resp.get("hits", {}).get("hits", [])
        yield from hits
        offset += len(hits)
        if not hits or offset >= resp["hits"].get("total", {}).get("value", 0):
            return


def parse_hit(hit: dict, item: str) -> RawRecord | None:
    """RawRecord (without body) for a search hit if it is a filing under `item`."""
    src = hit.get("_source", {})
    if item not in (src.get("items") or []):
        return None
    adsh = src.get("adsh") or hit["_id"].split(":")[0]
    filename = hit["_id"].split(":", 1)[1] if ":" in hit["_id"] else None
    cik = int((src.get("ciks") or ["0"])[0])
    folder = f"{ARCHIVES}/{cik}/{adsh.replace('-', '')}"
    name = company_name((src.get("display_names") or [""])[0])
    payload = {
        "adsh": adsh, "cik": cik, "form": src.get("form") or src.get("file_type"),
        "items": src.get("items"), "file_date": src.get("file_date"), "company": name,
        "biz_states": src.get("biz_states"), "sics": src.get("sics"), "matched_item": item,
        "document": f"{folder}/{filename}" if filename else None,
    }
    return RawRecord(
        source_key=adsh,
        payload=payload,
        org_name=name or None,
        reported_date=src.get("file_date"),
        url=f"{folder}/{adsh}-index.htm",
        title=f"{name}: Form {payload['form']} Item {item}",
    )


def document_text(html: str, item: str) -> str:
    """Text of the filing, starting at the cybersecurity item where it can be found."""
    text = BeautifulSoup(html, "lxml").get_text("\n")
    text = re.sub(r"[ \t\xa0]+", " ", text)
    text = re.sub(r"\s*\n\s*", "\n", text).strip()
    m = re.search(rf"Item\s*{re.escape(item)}", text, re.I)
    if m:
        text = text[m.start():]
        end = re.search(r"\n\s*(Item\s*9\.01|SIGNATURES?)\b", text, re.I)
        if end:
            text = text[: end.start()]
    return text[:MAX_BODY]


class SEC8K(Source):
    name = "sec_8k"
    description = "SEC Form 8-K Item 1.05 (material cybersecurity incidents) and Item 8.01 cyber disclosures"
    narrative = True

    def available(self) -> str | None:
        if not config.SEC_CONTACT:
            return "set BREACHCOMBER_CONTACT (name and email) — EDGAR requires a contact User-Agent"
        return None

    def fetch(self, since: str | None) -> Iterator[RawRecord]:
        today = date.today().isoformat()
        seen = set()
        for query, item, earliest in QUERIES:
            start = max(filter(None, [since, earliest, config.START_DATE]))
            for lo, hi in windows(start, today):
                for hit in search(query, lo, hi):
                    rec = parse_hit(hit, item)
                    if rec is None or rec.source_key in seen:
                        continue
                    seen.add(rec.source_key)
                    if doc := rec.payload["document"]:
                        html = http.get(doc, min_interval=0.25, headers=_headers()).text
                        rec.body = document_text(html, item)
                    yield rec

    def extract(self, rec: RawRecord) -> list[Fact]:
        p = rec.payload
        states = p.get("biz_states") or []
        facts = []
        # Registrants can be foreign; business address in a US state makes US likely.
        if any(s in _US_STATES for s in states):
            facts.append(structured("country", "US", 0.8, evidence=f"business address state {states}"))
        elif not states:
            facts.append(structured("country", "US", 0.6, evidence="SEC registrant"))
        for sic in p.get("sics") or []:
            if sector := sector_from_sic(sic):
                facts.append(structured("sector", sector, 0.7, evidence=f"SIC {sic}"))
                break
        return facts
