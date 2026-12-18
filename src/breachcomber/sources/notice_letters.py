"""Helpers shared by the state breach-notice portals: dates, sectors and notice letters.

Portals link each notification to the sample letter sent to residents. The letter
usually says when the breach happened and how (e.g. "a vulnerability in MOVEit
Transfer"), which is what timing and access-vector extraction need, so its text
becomes the record body. Letters are fetched once and their text cached on disk.
"""

import hashlib
import io
import logging
import re
from datetime import date

import httpx
from pypdf import PdfReader

from .. import http
from ..config import CACHE_DIR

log = logging.getLogger("breachcomber.sources")

LETTER_CHARS = 15_000  # letters run 1-5 pages; longer bodies are exhibits or repeats

_MDY = re.compile(r"^\s*(\d{1,2})\s*[/-]+\s*(\d{1,2})\s*[/-]+\s*(\d{2}|\d{4})\s*$")


def mdy(text: str | None) -> str | None:
    """ISO date from "M/D/YYYY", "M-D-YY", "8-13--2026" etc.; None for anything else (portals hold stray notes)."""
    if not text or not (m := _MDY.match(text)):
        return None
    mo, d, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if y < 100:
        y += 2000
    try:
        return date(y, mo, d).isoformat()
    except ValueError:
        return None


_MONTHS = ("january|february|march|april|may|june|july|august|september|october|november|december|"
           "jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec")
_LONG = rf"(?:{_MONTHS})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}}"
_NUM = r"\d{1,2}/\d{1,2}/\d{4}"
_BETWEEN = re.compile(rf"\bbetween\s+(?:approximately\s+|on\s+or\s+about\s+)?({_LONG}|{_NUM})"
                      rf",?\s+(?:and|to|through)\s+(?:approximately\s+|on\s+or\s+about\s+)?({_LONG}|{_NUM})", re.I)


def _long_date(s: str) -> str | None:
    from dateutil import parser

    s = re.sub(r"(\d)(st|nd|rd|th)", r"\1", s).replace("Sept", "Sep").replace(".", "")
    try:
        return parser.parse(s).date().isoformat()
    except ValueError, OverflowError:
        return None


_MONTH_YEAR = re.compile(rf"\b({_MONTHS})\.?,?\s+(\d{{4}})\b", re.I)
_ANY_DATE = re.compile(rf"\d{{1,2}}\s*/\s*\d{{1,2}}\s*/\s*\d{{2,4}}|{_LONG}", re.I)


def date_span(text: str | None) -> tuple[str | None, str | None, str]:
    """(first, last, precision) of the dates in a cell like "02/14/2025 – 05/13/2025",
    "Ransomware detected February 16, 2023" or "Late June 2023" (month precision)."""
    text = text or ""
    days = sorted(filter(None, (mdy(t) if "/" in t else _long_date(t) for t in _ANY_DATE.findall(text))))
    if days:
        return days[0], days[-1], "day"
    months = sorted(filter(None, (_long_date(f"{mo} 1, {y}") for mo, y in _MONTH_YEAR.findall(text))))
    if months:
        return months[0], months[-1], "month"
    return None, None, "day"


_MAILING = re.compile(r"notif|mail(?:ed|ing)|letters?\b|sent\b|residents", re.I)


def window_from_letter(text: str, reported: str | None) -> tuple[str, str, str] | None:
    """(start, end, quote) for the first "between <date> and <date>" in a letter.

    Letters use this phrase for the window of unauthorized access ("accessed between
    May 27, 2023 and May 31, 2023"). Only a well-ordered window ending by the notice
    date is accepted; anything else is left to the rule/LLM extractors."""
    for m in _BETWEEN.finditer(text or ""):
        a, b = (mdy(g) if "/" in g else _long_date(g) for g in m.groups())
        lead = text[max(0, m.start() - 80): m.start()]
        if _MAILING.search(lead):  # "notified ... between X and Y": the mailing window, not the breach
            continue
        if a and b and "2000" < a <= b and (not reported or b <= reported):
            return a, b, " ".join(text[max(0, m.start() - 120): m.end() + 40].split())
    return None


def pdf_text(data: bytes) -> str:
    """Plain text of a PDF; empty for scanned letters with no text layer."""
    try:
        reader = PdfReader(io.BytesIO(data))
        # A page cap bounds the parsing work an oversized or hostile PDF can cause.
        return "\n".join(page.extract_text() or "" for page in reader.pages[:20])
    except Exception as e:  # noqa: BLE001 - pypdf raises many types (DependencyError for AES, ...)
        log.info("unreadable PDF: %r", e)
        return ""


def _clean(text: str) -> str:
    text = re.sub(r"[ \t\xa0]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def letter_text(url: str, cache: str, min_interval: float = 2.0) -> str:
    """Text of a notice letter (PDF, or the page's text for HTML), cached under CACHE_DIR/<cache>.

    Missing letters (4xx) are cached as empty so they aren't refetched; network
    errors aren't cached, so the next run retries."""
    path = CACHE_DIR / cache / (hashlib.sha1(url.encode()).hexdigest()[:20] + ".txt")
    if path.exists():
        return path.read_text()
    try:
        resp = http.get(url, min_interval=min_interval)
    except httpx.HTTPStatusError as e:
        if not 400 <= e.response.status_code < 500:
            return ""
        text = ""
    except httpx.TransportError:
        return ""
    else:
        ctype = resp.headers.get("content-type", "")
        if "pdf" in ctype or resp.content[:5] == b"%PDF-":
            text = pdf_text(resp.content)
        elif "html" in ctype or "text" in ctype:
            from bs4 import BeautifulSoup

            text = BeautifulSoup(resp.text, "lxml").get_text("\n")
        else:  # .docx and the like: not worth a parser for a handful of letters
            text = ""
    text = _clean(text)[:LETTER_CHARS]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return text


_SECTORS = {
    "health": "healthcare", "heath": "healthcare", "medical": "healthcare", "financ": "finance", "insurance": "finance",
    "bank": "finance", "government": "government", "governmental": "government", "education": "education",
    "school": "education", "technology": "technology", "retail": "retail", "manufactur": "manufacturing",
    "hospitality": "hospitality", "professional services": "legal_professional", "legal": "legal_professional",
    "not for profit": "nonprofit", "nonprofit": "nonprofit", "non profit": "nonprofit", "energy": "energy",
    "utilit": "energy", "telecom": "telecom", "transport": "transportation", "real estate": "construction_real_estate",
    "construction": "construction_real_estate", "skilled trades": "construction_real_estate",
}


def sector(label: str | None) -> str | None:
    """Taxonomy sector for a portal's industry label ("Health Care", "Financial Services"...)."""
    low = (label or "").lower().replace("-", " ")
    for key, slug in _SECTORS.items():
        if key in low:
            return slug
    return None


def count(text: str | None) -> int | None:
    """Resident count from a cell like "8,002"; None for blanks, "Unknown", ranges..."""
    s = (text or "").replace(",", "").strip()
    return int(s) if s.isdigit() else None
