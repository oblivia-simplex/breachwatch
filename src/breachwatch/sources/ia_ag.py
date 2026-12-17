"""Iowa Attorney General: security breach notifications.

Iowa posts notices for breaches affecting more than 500 Iowans, one archive page
per year, each listing the organization, its industry, the date reported and the
notice letter(s) (PDF; supplements are listed after the initial notice). The page
gives no breach date or count, so the letters' text is the body and the breach
window is read from a "between <date> and <date>" phrase where a letter has one.
robots.txt asks for a 5-second crawl delay.
"""

import re

from bs4 import BeautifulSoup

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import letter_text, mdy, sector, window_from_letter

SITE = "https://www.iowaattorneygeneral.gov"
LISTING = f"{SITE}/for-consumers/security-breach-notifications"
CRAWL_DELAY = 5
# The year selector is built from a JS array: { year: "2021", url: "/for-consumers/..." }
_YEAR_PAGE = re.compile(r'year:\s*"(\d{4})",\s*url:\s*"(/for-consumers/security-breach-notifications/[^"]+)"')


def year_pages(html: str) -> dict[int, str]:
    return {int(y): SITE + path for y, path in _YEAR_PAGE.findall(html)}


def parse_year(html: str) -> list[dict]:
    rows = []
    for card in BeautifulSoup(html, "lxml").select("article.sby-record-card"):
        def field(cls):
            el = card.select_one(f".{cls}")
            return el.get_text(" ", strip=True) if el else ""

        links = [(a.get("href"), a.get_text(" ", strip=True)) for a in card.select("a.sby-file-link") if a.get("href")]
        rows.append({
            "name": field("sby-business-name"),
            "industry": field("sby-industry-value") or card.get("data-industry"),
            "reported_raw": field("sby-date-value"),
            "reported": mdy(field("sby-date-value")),
            "letters": [{"url": h if h.startswith("http") else SITE + h, "label": t} for h, t in links],
        })
    return rows


class IowaAG(Source):
    name = "ia_ag"
    description = "Iowa AG security breach notifications (>500 Iowans, with notice letters)"
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        pages = year_pages(http.get(LISTING, min_interval=CRAWL_DELAY).text)
        for year, url in sorted(pages.items()):
            if year < int(cutoff[:4]):
                continue
            for r in parse_year(http.get(url, min_interval=CRAWL_DELAY).text):
                if not r["name"] or not r["reported"] or r["reported"] < cutoff:
                    continue
                texts = [letter_text(lt["url"], "ia_ag", min_interval=CRAWL_DELAY) for lt in r["letters"]]
                body = "\n\n----\n\n".join(t for t in texts if t)
                window = window_from_letter(texts[0] if texts else "", r["reported"])
                payload = {**r, "letter_window": window}
                yield RawRecord(
                    source_key=f"{r['name']}|{r['reported']}",
                    payload=payload,
                    org_name=r["name"],
                    event_date=window[0] if window else None,
                    reported_date=r["reported"],
                    url=r["letters"][0]["url"] if r["letters"] else url,
                    title=f"{r['name']} notified Iowa residents of a breach",
                    body=body or None,
                )

    def extract(self, rec):
        facts = [structured("country", "US", 0.3, evidence="Notified Iowa AG")]
        if s := sector(rec.payload.get("industry")):
            facts.append(structured("sector", s, 0.7, evidence=f"Iowa AG industry: {rec.payload['industry']}"))
        return facts
