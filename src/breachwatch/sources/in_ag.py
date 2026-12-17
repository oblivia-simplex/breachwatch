"""Indiana Attorney General: data breach year-to-date reports.

One PDF per year lists every notification: organization, date notification was
sent, date the breach occurred, Indiana residents affected and total affected
(everyone notified, all states). The current year's PDF is replaced as it grows,
so links are read from the listing page each run. No notice letters are posted.

Rows are single text runs with no column positions, so a row with only one count
is ambiguous (Indiana or total?) and its count is dropped; a row with one date is
taken to give the notification date (always filled) and no breach date.
"""

import re

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import mdy, pdf_text

SITE = "https://www.in.gov"
LISTING = f"{SITE}/attorneygeneral/consumer-protection-division/id-theft-prevention/security-breaches/"
_REPORT_LINK = re.compile(r'href="(/attorneygeneral/[^"]+\.pdf)"[^>]*>(?:\s|&nbsp;)*(\d{4})(?:\s|&nbsp;)*<', re.I)
_D = r"\d{1,2}/\d{1,2}/\d{2,4}"
_ROW = re.compile(rf"^(?P<name>.+?) (?P<d1>{_D})(?: (?P<d2>{_D}))?(?: (?P<n1>[\d,]+))?(?: (?P<n2>[\d,]+))?$")
_PAGE = re.compile(r"^\d+ of \d+$")


def report_links(html: str) -> dict[int, str]:
    """{year: PDF URL} from the listing page."""
    return {int(y): SITE + path for path, y in _REPORT_LINK.findall(html)}


def _n(s: str | None) -> int | None:
    return int(s.replace(",", "")) if s else None


def parse_report(text: str) -> list[dict]:
    lines = [re.sub(r"\s+", " ", ln.replace("\xa0", " ").replace("‐", "-")).strip() for ln in text.splitlines()]
    numbered = any(ln.lower().startswith("row no") for ln in lines[:5])
    rows = []
    for ln in lines:
        if not ln or ln.lower().startswith(("row no", "matter:")) or _PAGE.match(ln):
            continue
        if numbered:
            ln = re.sub(r"^\d+ ", "", ln, count=1)
        if not (m := _ROW.match(ln)):
            continue
        n1, n2 = _n(m["n1"]), _n(m["n2"])
        breach = mdy(m["d2"]) if m["d2"] else None
        notified = mdy(m["d1"])
        rows.append({
            "name": m["name"].strip(" ,"), "line": ln,
            "notified": notified,
            # Typos such as 5/1/2037 put the breach after its notice; drop those.
            "breach": breach if breach and notified and breach <= notified else None,
            "indiana_affected": n1 if n2 is not None else None,
            "total_affected": n2,
        })
    return rows


class IndianaAG(Source):
    name = "in_ag"
    description = "Indiana AG data breach year-to-date reports"

    def fetch(self, since):
        cutoff = since or START_DATE
        links = report_links(http.get(LISTING, min_interval=2).text)
        for year, url in sorted(links.items()):
            if year < int(cutoff[:4]) - 1:  # a year's report can hold notices sent late the year before
                continue
            for r in parse_report(pdf_text(http.get(url, min_interval=2).content)):
                if not r["notified"] or r["notified"] < cutoff:
                    continue
                yield RawRecord(
                    source_key=f"{r['name']}|{r['notified']}|{r['breach'] or ''}",
                    payload={**r, "report_year": year, "report_url": url},
                    org_name=r["name"],
                    event_date=r["breach"],
                    reported_date=r["notified"],
                    url=url,
                    title=f"{r['name']} notified Indiana residents of a breach",
                )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified Indiana AG")]
        ev = f"Indiana AG report: {p['line']}"
        if p.get("indiana_affected"):
            facts.append(structured("records_affected", p["indiana_affected"], 0.9, qualifier="US-IN", evidence=ev))
        if p.get("total_affected"):
            facts.append(structured("records_affected", p["total_affected"], 0.85, qualifier="global", evidence=ev))
        return facts
