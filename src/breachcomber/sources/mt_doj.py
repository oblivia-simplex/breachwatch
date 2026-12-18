"""Montana DOJ Office of Consumer Protection: reported data breaches.

One table on one page lists every notification since 2015 with the breach's start
and end dates, the date reported, the number of Montanans affected and the notice
letter (PDF), whose text becomes the body. Counts cover Montana residents only.
robots.txt allows crawling (content signal: search=yes, ai-train=no); nothing here
trains a model.
"""

from bs4 import BeautifulSoup

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import count, date_span, letter_text, mdy

URL = "https://dojmt.gov/office-of-consumer-protection/reported-data-breaches/"


def parse(html: str) -> list[dict]:
    """Rows of the breach table as dicts (letter URL resolved, dates ISO or None)."""
    table = BeautifulSoup(html, "lxml").find("table")
    rows = []
    for tr in table.find("tbody").find_all("tr"):
        cells = tr.find_all("td")
        if len(cells) < 6:
            continue
        text = [c.get_text(" ", strip=True) for c in cells]
        link = cells[1].find("a")
        rows.append({
            "row_id": tr.get("data-row_id"),
            "name": text[0].strip().rstrip(","),
            "letter_url": link.get("href") if link else None,
            "start_raw": text[2], "end_raw": text[3], "reported_raw": text[4], "affected_raw": text[5],
            "start": date_span(text[2])[0], "end": date_span(text[3])[1], "precision": date_span(text[2])[2],
            "reported": mdy(text[4]),
            "montanans_affected": count(text[5]),
        })
    return rows


class MontanaDOJ(Source):
    name = "mt_doj"
    description = "Montana DOJ reported data breaches (with notice letters)"
    narrative = True  # the body is the notice letter

    def fetch(self, since):
        cutoff = since or START_DATE
        for r in parse(http.get(URL, min_interval=2).text):
            if not r["name"] or not r["reported"] or r["reported"] < cutoff:
                continue
            body = letter_text(r["letter_url"], "mt_doj", min_interval=1.5) if r["letter_url"] else ""
            yield RawRecord(
                source_key=r["row_id"] or f"{r['name']}|{r['reported']}|{r['start_raw']}",
                payload=r,
                org_name=r["name"],
                event_date=r["start"] if r["start"] and r["start"] <= r["reported"] else None,
                event_precision=r["precision"],
                reported_date=r["reported"],
                url=r["letter_url"] or URL,
                title=f"{r['name']} notified Montana residents of a breach",
                body=body or None,
            )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified Montana DOJ")]
        if (n := p.get("montanans_affected")) is not None and n > 0:
            facts.append(structured("records_affected", n, 0.95, qualifier="US-MT",
                                    evidence=f"Montanans affected: {p['affected_raw']}"))
        return facts
