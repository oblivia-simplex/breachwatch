"""Massachusetts Office of Consumer Affairs and Business Regulation: data breach reports.

OCABR publishes one PDF per year listing every breach notification it received
(about 2,200 a year): breach number, date reported to OCABR, organization, its
type, Massachusetts residents affected and Yes/No flags for the data exposed. The
current year's PDF is replaced as it grows, so links are read from the listing
page each run. No letters or breach dates are published (letters only by public
records request), so the date is the report date.

Three layouts: from 2024 numbers look like "2025-29", the type column is the
organization type and five flags follow (SSN, medical, financial account,
driver's licence, card); in 2023 numbers are plain ("28815"), the type column
is the breach medium (Electronic/Paper) and four flags follow (SSN, account,
driver's licence, card); up to 2022 dates are M/D/YYYY and "No" cells are blank,
so the flags can't be placed and only name, date, medium and count are read.

Access: mass.gov robots.txt allows /lists/ and /doc/ for all agents (it disallows
/node/, /media/ and /search/, which aren't used). Earlier probes saw 403s from
the site's firewall; the plain Breachcomber user agent is served as of Dec 2026.
"""

import io
import logging
import re
from datetime import datetime

from pypdf import PdfReader

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import sector

log = logging.getLogger("breachcomber.sources")

LISTING = "https://www.mass.gov/lists/data-breach-notification-reports"
_REPORT = re.compile(r'href="(https://www\.mass\.gov/doc/data-breach-report-(\d{4})/download)"')
MAX_PAGES = 600  # ~230 pages a year; bounds the work a malformed PDF can cause

_ROW = re.compile(r"(?m)^(\d{4}-\s*\d+|\d{5,6})\s+(\d{1,2}-[A-Za-z]{3}-\d{2,4}|\d{1,2}/\d{1,2}/\d{4})\b")
_TAIL = re.compile(r"^(?P<rest>.+?)\s+(?P<n>-?[\d,]+)\s+(?P<flags>(?:(?:Yes|No)\b\s*){4,5})")
# 2019-2022: blank cells instead of "No", so flags can't be placed; a "Yes" may sit before the count.
_TAIL_OLD = re.compile(r"^(?P<rest>.+?\b(?:Electronic|Paper|Both|Undefined))\s+(?:Yes\s+)?(?P<n>[\d,]+)(?:\s+Yes\b)*")
# Type column values seen 2023-2026 (with the reports' own spellings), longest first.
_TYPES = sorted([
    "Banks & Credit Unions", "Financial Services Company", "Insurance Company", "Health Care", "Medical",
    "Educational", "State Government", "Local Government", "Federal Government", "Governent", "Government",
    "Technology", "Telecommunications", "Manufacturing", "Not-for-profit", "Retail", "Commercial",
    "Hospitality Industry", "Entertainment", "Trade Union", "Other", "Electronic", "Paper", "Both", "Undefined",
], key=len, reverse=True)
_TYPE_END = re.compile(r"\s*(" + "|".join(re.escape(t) for t in _TYPES) + r")$", re.I)
_FLAGS_NEW = ("ssn", "medical", "financial_account", "drivers_license", "payment_card")
_FLAGS_OLD = ("ssn", "financial_account", "drivers_license", "payment_card")
_DATA_TYPE = {"ssn": "government_id", "medical": "health", "financial_account": "financial",
              "drivers_license": "government_id", "payment_card": "payment_card"}


def report_links(html: str) -> dict[int, str]:
    """{year: PDF URL} from the listing page."""
    return {int(y): url for url, y in _REPORT.findall(html)}


def report_text(data: bytes) -> str:
    """Text of every page of a report (notice_letters.pdf_text stops at 20 pages)."""
    try:
        reader = PdfReader(io.BytesIO(data))
        return "\n".join(p.extract_text() or "" for p in reader.pages[:MAX_PAGES])
    except Exception as e:  # noqa: BLE001 - pypdf raises many types
        log.info("unreadable MA report: %r", e)
        return ""


def _date(s: str) -> str | None:
    for fmt in ("%d-%b-%y", "%d-%b-%Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(s, fmt).date().isoformat()
        except ValueError:
            continue
    return None


def parse_report(text: str) -> list[dict]:
    starts = list(_ROW.finditer(text))
    rows = []
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        body = " ".join(text[m.end():end].split())  # names wrap over lines; page headers trail the row
        old = "/" in m[2]  # the 2019-2022 layout is the one with M/D/YYYY dates
        if not (t := (_TAIL_OLD if old else _TAIL).match(body)):
            continue
        rest, org_type = t["rest"], None
        if ty := _TYPE_END.search(rest):
            org_type, rest = ty.group(1), rest[:ty.start()]
        name = rest.strip(" ,")
        flags = [] if old else t["flags"].split()
        keys = _FLAGS_NEW if len(flags) == 5 else _FLAGS_OLD
        n = int(t["n"].replace(",", ""))
        if not name or re.fullmatch(r"(?:withdrawn\s*)+", name, re.I):  # "Withdrawn Withdrawn"
            continue
        rows.append({
            "breach_number": re.sub(r"\s+", "", m[1]),
            "reported_raw": m[2], "reported": _date(m[2]),
            "name": name, "type": org_type,
            "ma_residents": n if n >= 0 else None,
            "exposed": [k for k, f in zip(keys, flags) if f == "Yes"],
            "line": f"{m[1]} {m[2]} {t.group(0)}".strip(),
        })
    return rows


class MassachusettsOCABR(Source):
    name = "ma_ocabr"
    description = "Massachusetts OCABR data breach notification reports (yearly PDFs)"

    def fetch(self, since):
        cutoff = since or START_DATE
        for year, url in sorted(report_links(http.get(LISTING, min_interval=3).text).items()):
            if year < int(cutoff[:4]):
                continue
            for r in parse_report(report_text(http.get(url, min_interval=3).content)):
                if not r["reported"] or r["reported"] < cutoff:
                    continue
                yield RawRecord(
                    source_key=r["breach_number"],
                    payload={**r, "report_year": year, "report_url": url},
                    org_name=r["name"],
                    reported_date=r["reported"],
                    url=url,
                    title=f"{r['name']} notified Massachusetts residents of a breach",
                )

    def extract(self, rec):
        p = rec.payload
        ev = f"Massachusetts OCABR report: {p['line']}"
        facts = [structured("country", "US", 0.3, evidence="Notified Massachusetts OCABR")]
        if (n := p.get("ma_residents")) and n > 0:
            facts.append(structured("records_affected", n, 0.9, qualifier="US-MA", evidence=ev))
        if s := sector(p.get("type")):
            facts.append(structured("sector", s, 0.6, evidence=f"OCABR organization type: {p['type']}"))
        for slug in sorted({_DATA_TYPE[k] for k in p.get("exposed", [])}):
            facts.append(structured("data_type", slug, 0.85, evidence=ev))
        return facts
