"""South Carolina Department of Consumer Affairs: security breach notices.

Businesses must send SCDCA a copy of the consumer notice when a breach affects
more than 1,000 South Carolina residents. One table on one page lists every notice
since 2019 (organization, date reported, SC residents affected) with the consumer
letter as a PDF, whose text becomes the body. About 100-140 notices a year
(119 in 2024, 94 in 2025, 114 in 2026 to mid-December); being large breaches,
they are the ones most likely to appear on leak sites.

Access: consumer.sc.gov robots.txt allows all agents outside Drupal admin paths.
"""

from bs4 import BeautifulSoup

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import count, letter_text, mdy, window_from_letter

SITE = "https://consumer.sc.gov"
URL = f"{SITE}/identity-theft-unit/security-breach-notices"
INTERVAL = 2.0


def parse(html: str) -> list[dict]:
    table = BeautifulSoup(html, "lxml").find("table")
    rows = []
    for tr in table.find_all("tr") if table else []:
        cells = tr.find_all("td")
        if len(cells) < 3:
            continue
        text = [c.get_text(" ", strip=True) for c in cells]
        link = cells[0].find("a", href=True)
        href = link["href"] if link else None
        rows.append({
            "name": text[0].strip().rstrip(","),
            "reported_raw": text[1], "reported": mdy(text[1]),
            "affected_raw": text[2], "sc_affected": count(text[2]),
            "letter_url": (SITE + href if href.startswith("/") else href) if href else None,
        })
    return rows


class SouthCarolinaDCA(Source):
    name = "sc_dca"
    description = "South Carolina Consumer Affairs security breach notices (with letters)"
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        for r in parse(http.get(URL, min_interval=INTERVAL).text):
            if not r["name"] or not r["reported"] or r["reported"] < cutoff:
                continue
            text = letter_text(r["letter_url"], "sc_dca", min_interval=INTERVAL) if r["letter_url"] else ""
            window = window_from_letter(text, r["reported"])
            yield RawRecord(
                source_key=f"{r['name']}|{r['reported']}",
                payload={**r, "letter_window": window},
                org_name=r["name"],
                event_date=window[0] if window else None,
                reported_date=r["reported"],
                url=r["letter_url"] or URL,
                title=f"{r['name']} notified South Carolina residents of a breach",
                body=text or None,
            )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified South Carolina DCA")]
        if (n := p.get("sc_affected")) and n > 0:
            facts.append(structured("records_affected", n, 0.95, qualifier="US-SC",
                                    evidence=f"Affected SC residents: {p['affected_raw']}"))
        return facts
