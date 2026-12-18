"""UK Information Commissioner's Office enforcement actions on data security.

Monetary penalties, reprimands, enforcement notices and prosecutions name the
organization, and their notices usually describe how the breach happened.
The ICO's listing also covers unsolicited-marketing (PECR) cases, which aren't
breaches and are skipped. Each action's notice PDF is fetched once and its
text cached; the site asks crawlers to wait 6 seconds between requests (robots.txt).

Fines are stated in GBP. They are converted to USD at an approximate annual
average rate (below), and the evidence keeps the original figure and the rate.
"""

import io
import re
import time
from datetime import datetime

from pypdf import PdfReader
from pypdf.errors import PyPdfError

from .. import http
from ..config import CACHE_DIR, START_DATE
from ..models import RawRecord
from ..normalize import parse_number
from .base import Source, structured

SITE = "https://ico.org.uk"
API = f"{SITE}/api/search"
ENFORCEMENT_PAGE_ID = 17222  # the "Enforcement action" listing's search root
CRAWL_DELAY = 6

# Approximate annual-average USD per GBP (Bank of England / market averages, rounded).
# 2025-2026 values are approximate; refine if exact conversions matter.
USD_PER_GBP = {2018: 1.34, 2019: 1.28, 2020: 1.28, 2021: 1.38, 2022: 1.24, 2023: 1.24, 2024: 1.28,
               2025: 1.32, 2026: 1.33}

SECURITY = re.compile(r"breach|cyber|attack|ransomware|hack|unauthoris|unlawfully (?:obtain|access)|exposed|disclos|"
                      r"lost|stolen|"
                      r"security|leak|phishing|malware|compromis|accessed", re.I)
# Unsolicited-marketing (PECR) cases: calls, texts, emails, cookies. Not breaches.
MARKETING = re.compile(r"unsolicited|direct marketing|nuisance call|telephone preference|\bTPS\b|\bPECR\b|spam|"
                       r"cookies", re.I)
FINE = re.compile(r"£\s?(\d[\d,.]*)\s*(million|m\b|thousand|k\b)?", re.I)

_SECTORS = {
    "Criminal justice": "government", "Local government": "government", "Central government": "government",
    "Regulators": "government", "Political": "government", "Finance insurance and credit": "finance",
    "Health": "healthcare", "Social care": "healthcare", "Utilities": "energy",
    "Online technology and telecoms": "technology", "Retail and manufacture": "retail",
    "Charitable and voluntary": "nonprofit", "Education and childcare": "education", "Legal": "legal_professional",
    "Transport and leisure": "transportation", "Land or property services": "construction_real_estate",
    "Media": "media",
}
_ACTIONS = {"Monetary penalties": "monetary penalty", "Reprimands": "reprimand",
            "Enforcement notices": "enforcement notice", "Prosecutions": "prosecution"}


def parse_meta(meta: str) -> tuple[str | None, str | None, str | None]:
    """"27 November 2026, Reprimands, Local government" -> (iso date, action, sector label)."""
    parts = [p.strip() for p in meta.split(",")]
    try:
        day = datetime.strptime(parts[0], "%d %B %Y").date().isoformat()
    except ValueError, IndexError:
        day = None
    action = next((p for p in parts[1:] if p in _ACTIONS), None)
    sector = next((p for p in reversed(parts[1:]) if p not in _ACTIONS), None)
    return day, action, sector


def is_security_case(item: dict) -> bool:
    text = f"{item['title']} {item['description']}"
    _, _, sector = parse_meta(item["filterItemMetaData"])
    return sector != "Marketing" and not MARKETING.search(text) and bool(SECURITY.search(text))


def fine_usd(text: str, year: int) -> tuple[int, str] | None:
    """First "£..." amount in a fine sentence, converted to USD, with an evidence note."""
    for m in FINE.finditer(text):
        window = text[max(0, m.start() - 80): m.end() + 40].lower()
        if not re.search(r"fine|penalt", window):
            continue
        gbp = parse_number(m.group(1) + " " + (m.group(2) or ""))
        if not gbp:
            continue
        rate = USD_PER_GBP.get(year) or USD_PER_GBP[max(USD_PER_GBP)]
        return int(round(gbp * rate)), f"£{gbp:,.0f} at ~{rate} USD/GBP ({year} average)"
    return None


PDF_LINK = re.compile(r'href="(/media2/[^"]+\.pdf)"', re.I)
STORY = re.compile(r"background to the (?:incident|breach)|initial access|gained (?:initial )?access|"
                   r"threat actor|cyber[- ]?attack|the incident", re.I)


def pdf_text(data: bytes) -> str:
    """Plain text of a PDF; empty for scanned notices with no text layer."""
    try:
        reader = PdfReader(io.BytesIO(data))
        # A page cap bounds the parsing work an oversized or hostile PDF can cause.
        return "\n".join(page.extract_text() or "" for page in reader.pages[:40])
    except PyPdfError:
        return ""


def notice_excerpt(text: str, head: int = 3000, window: int = 12000) -> str:
    """Opening of a notice plus the stretch where it narrates the incident (notices run to 100+ pages)."""
    text = re.sub(r"[ \t]+", " ", text)
    if len(text) <= head + window:
        return text
    m = STORY.search(text, head)
    start = max(head, m.start() - min(500, window // 4)) if m else head
    return text[:head] + "\n[...]\n" + text[start:start + window]


class ICOEnforcement(Source):
    name = "ico_enforcement"
    description = "UK ICO enforcement actions on data security"
    narrative = True

    def _listing(self):
        page = 1
        while True:
            resp = http.client().post(API, json={"filters": [], "pageNumber": page, "order": "newest",
                                                 "rootPageId": ENFORCEMENT_PAGE_ID})
            resp.raise_for_status()
            data = resp.json()
            yield from data["results"]
            if not data["pagination"].get("hasMore"):
                return
            page += 1
            time.sleep(CRAWL_DELAY)

    def _page_text(self, item: dict) -> str:
        """Text of the action's notice PDF (cached), trimmed to the parts that tell the story."""
        cache = CACHE_DIR / "ico_enforcement" / f"{item['id']}.txt"
        if cache.exists():
            return cache.read_text()
        time.sleep(CRAWL_DELAY)  # also spaces this GET from the listing POSTs, which http.get doesn't track
        html = http.get(SITE + item["url"], min_interval=0).text
        pdfs = [u for u in PDF_LINK.findall(html) if "welsh" not in u.lower() and "cymraeg" not in u.lower()]
        text = ""
        if pdfs:
            time.sleep(CRAWL_DELAY)
            text = notice_excerpt(pdf_text(http.get(SITE + pdfs[0], min_interval=0).content))
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(text)
        return text

    def fetch(self, since):
        cutoff = since or START_DATE
        for item in self._listing():
            day, action, sector = parse_meta(item["filterItemMetaData"])
            if not day or day < cutoff or not is_security_case(item):
                continue
            notice = self._page_text(item)
            yield RawRecord(
                source_key=str(item["id"]),
                payload={**item, "action": action, "sector_label": sector},
                org_name=item["title"].strip(),
                reported_date=day,
                url=SITE + item["url"],
                title=f"ICO {_ACTIONS.get(action, 'action')}: {item['title'].strip()}",
                body=f"{item['description']}\n\n{notice}".strip()[:20_000],
            )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "GB", 0.9, evidence="UK ICO enforcement action")]
        if sector := _SECTORS.get(p.get("sector_label") or ""):
            facts.append(structured("sector", sector, 0.8))
        if p.get("action") == "Monetary penalties":
            if fine := fine_usd(f"{p['description']}\n{rec.body or ''}", int(rec.reported_date[:4])):
                facts.append(structured("cost_usd", fine[0], 0.9, qualifier="fine", evidence=fine[1]))
        return facts

