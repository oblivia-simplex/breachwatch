"""Vermont Attorney General: security breach notices.

Two eras on one listing page:
* From 2026-04-17 a summary table (date reported, organization, type, Vermont
  residents affected, categories of data). Letters are no longer posted.
* Before that, one document per notice ("2026-04-10 Acme, Inc. - Data Breach
  Notice to Consumers") with the consumer letter as a PDF, paged newest first;
  the archive online starts in September 2022. The letter text is the body and
  the breach window is read from a "between <date> and <date>" phrase.
Counts cover Vermont residents only.
"""

import json
import re

from bs4 import BeautifulSoup

from .. import http
from ..config import CACHE_DIR, START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import count, letter_text, mdy, sector, window_from_letter

SITE = "https://ago.vermont.gov"
LISTING = f"{SITE}/categories/security-breach-notices"
INTERVAL = 1.5
_TITLE = re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})[\s-]+(.+)$")
# "Acme - Data Breach Notice to Consumers", "Eurail BV-Date Brach Notice...", "Acme Data Breach Notice VT"
_SUFFIX = re.compile(r"\s*[-–]?\s*Dat[ae]\s+Br\w*ch\s+Notice.*$", re.I)
_PDF = re.compile(r'href="(/sites/ago/files/documents/[^"]+\.pdf)"', re.I)


def parse_table(html: str) -> list[dict]:
    """Rows of the post-April-2026 summary table."""
    table = BeautifulSoup(html, "lxml").find("table")
    if not table:
        return []
    head = [th.get_text(" ", strip=True).lower() for th in table.find_all("th")]
    rows = []
    for tr in table.find_all("tr"):
        cells = [td.get_text(" ", strip=True) for td in tr.find_all("td")]
        if len(cells) != len(head) or not cells:
            continue
        r = dict(zip(head, cells))
        date_raw = r.get("date reported to ago", "")
        rows.append({
            "name": r.get("reporting organization name", "").strip(),
            "org_type": r.get("reporting organization type"),
            "reported_raw": date_raw, "reported": mdy(date_raw),
            "affected_raw": r.get("number of vt residents affected", ""),
            "vermonters_affected": count(r.get("number of vt residents affected")),
            "data_categories": r.get("categories of data breached"),
        })
    return rows


def parse_documents(html: str) -> list[dict]:
    """Notice documents listed on one page: {path, title, name, reported}."""
    docs, seen = [], set()
    for a in BeautifulSoup(html, "lxml").select('a[rel="bookmark"][href^="/document/"]'):
        path, title = a["href"], a.get_text(" ", strip=True)
        if path in seen or not title:
            continue
        seen.add(path)
        m = _TITLE.match(title)  # typos like "20226-04-08" don't match and are skipped
        name = None
        if m:
            rest = m[4] if " " in m[4] else m[4].replace("-", " ")  # "University-of-Alaska-Data-Breach-..."
            name = _SUFFIX.sub("", rest).strip(" -–,") or None
        reported = mdy(f"{m[2]}/{m[3]}/{m[1]}") if m else None
        docs.append({"path": path, "title": title, "name": name, "reported": reported})
    return docs


def max_page(html: str) -> int:
    return max((int(n) for n in re.findall(r'href="\?page=(\d+)"', html)), default=0)


class VermontAG(Source):
    name = "vt_ag"
    description = "Vermont AG security breach notices (letters to April 2026, then summary table)"
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        first = http.get(LISTING, min_interval=INTERVAL).text
        for r in parse_table(first):
            if not r["name"] or not r["reported"] or r["reported"] < cutoff:
                continue
            yield RawRecord(
                source_key=f"table|{r['name']}|{r['reported']}",
                payload=r,
                org_name=r["name"],
                reported_date=r["reported"],
                url=LISTING,
                title=f"{r['name']} notified Vermont residents of a breach",
            )
        last = max_page(first)
        for page in range(last + 1):
            html = first if page == 0 else http.get(LISTING, params={"page": page}, min_interval=INTERVAL).text
            docs = parse_documents(html)
            for d in docs:
                if not d["name"] or not d["reported"] or d["reported"] < cutoff:
                    continue
                yield self._document(d)
            if docs and all(d["reported"] and d["reported"] < cutoff for d in docs):
                return  # newest first: everything further back is older

    def _letter_url(self, path: str) -> str | None:
        """PDF link on a notice's document page (cached: archived notices don't change)."""
        cache = CACHE_DIR / "vt_ag" / "documents.jsonl"
        if not hasattr(self, "_docs"):
            self._docs = {}
            if cache.exists():
                for line in cache.read_text().splitlines():
                    self._docs.update(json.loads(line))
        if path not in self._docs:
            pdf = _PDF.search(http.get(SITE + path, min_interval=INTERVAL).text)
            self._docs[path] = SITE + pdf.group(1) if pdf else None
            cache.parent.mkdir(parents=True, exist_ok=True)
            with cache.open("a") as f:
                f.write(json.dumps({path: self._docs[path]}) + "\n")
        return self._docs[path]

    def _document(self, d: dict) -> RawRecord:
        letter_url = self._letter_url(d["path"])
        text = letter_text(letter_url, "vt_ag", min_interval=INTERVAL) if letter_url else ""
        window = window_from_letter(text, d["reported"])
        return RawRecord(
            source_key=d["path"],
            payload={**d, "letter_url": letter_url, "letter_window": window},
            org_name=d["name"],
            event_date=window[0] if window else None,
            reported_date=d["reported"],
            url=SITE + d["path"],
            title=f"{d['name']} notified Vermont residents of a breach",
            body=text or None,
        )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified Vermont AG")]
        if (n := p.get("vermonters_affected")) is not None and n > 0:
            facts.append(structured("records_affected", n, 0.9, qualifier="US-VT",
                                    evidence=f"Vermont residents affected: {p['affected_raw']}"))
        if s := sector(p.get("org_type")):
            facts.append(structured("sector", s, 0.6, evidence=f"Vermont AG organization type: {p['org_type']}"))
        return facts
