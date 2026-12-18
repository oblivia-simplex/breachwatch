"""Delaware Department of Justice: security breach notification database.

The table gives the organization, the date(s) of the breach, the date reported,
the number of potentially affected Delaware residents and a sample notice letter
(PDF), whose text becomes the body. Rows marked "Addendum"/"Supplemental" are
follow-up filings for an earlier notice. Counts cover Delaware residents only.
"""

import re

from bs4 import BeautifulSoup

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import count, date_span, letter_text

URL = "https://attorneygeneral.delaware.gov/fraud/cpu/securitybreachnotification/database/"
_FOLLOW_UP = re.compile(r"\(?\b(addendum|supplement(?:al)?(?: notice)?|update[d]?)\b\)?\s*(notices?)?", re.I)


def _name(cell) -> tuple[str, bool, str]:
    """(organization, is a follow-up filing, notes) from the name cell.

    The cell can hold the name plus extra paragraphs and asides, e.g. "Planet Home
    Lending, LLC (“Planet”)(software provider, Citrix Systems, Inc., vulnerability)"
    or "Supplemental to June 15 ... notices: <p>Harvard Pilgrim</p>". Aliases in
    quotes are dropped; other asides go to the notes (they often name the product)."""
    paras = [p.get_text(" ", strip=True) for p in cell.find_all("p")]
    loose = "".join(t for t in cell.find_all(string=True, recursive=False)).strip()
    parts = [t for t in ([loose] if loose else []) + paras if t] or [cell.get_text(" ", strip=True)]
    full = " ".join(parts)
    follow_up = bool(_FOLLOW_UP.search(full))
    # The name is the first part that isn't only a follow-up marker or a "...notices:" lead-in.
    names = [t for t in parts if _FOLLOW_UP.sub("", t).strip(" ()-–:") and not t.rstrip().endswith(":")]
    name = names[0] if names else parts[0]
    notes = [t for t in parts if t is not name and _FOLLOW_UP.sub("", t).strip(" ()-–:")]
    for aside in re.findall(r"\[([^\]]*)\]|\(([^()]*)\)", name):
        text = aside[0] or aside[1]
        if text.strip() and not re.match(r"^\s*[“\"].*[”\"]\s*$", text):
            notes.append(text.strip())
    name = re.sub(r"\[[^\]]*\]|\([^()]*\)", " ", name)
    name = _FOLLOW_UP.sub(" ", name)
    head, colon, tail = name.partition(":")
    if colon and (not head.strip() or head.strip()[:1].islower()):
        name = tail
    return re.sub(r"\s+", " ", name).strip(" ,-–:"), follow_up, "\n".join(notes)


def parse(html: str) -> list[dict]:
    table = BeautifulSoup(html, "lxml").find("table")
    rows = []
    for tr in table.find("tbody").find_all("tr"):
        cells = tr.find_all("td")
        if len(cells) < 5:
            continue
        name, follow_up, note = _name(cells[0])
        breach_raw = cells[1].get_text(" ", strip=True)
        reported_raw = cells[2].get_text(" ", strip=True)
        start, end, precision = date_span(breach_raw)
        link = cells[4].find("a")
        rows.append({
            "name": name, "follow_up": follow_up, "note": note,
            "breach_raw": breach_raw, "reported_raw": reported_raw,
            "start": start, "end": end, "precision": precision, "reported": date_span(reported_raw)[0],
            "affected_raw": cells[3].get_text(" ", strip=True),
            "delawareans_affected": count(cells[3].get_text(" ", strip=True)),
            "letter_url": link.get("href") if link else None,
        })
    return rows


class DelawareAG(Source):
    name = "de_ag"
    description = "Delaware DOJ security breach notifications (with notice letters)"
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        for r in parse(http.get(URL, min_interval=2).text):
            if not r["name"] or not r["reported"] or r["reported"] < cutoff:
                continue
            letter = letter_text(r["letter_url"], "de_ag") if r["letter_url"] else ""
            body = "\n\n".join(filter(None, [r["note"], f"Date(s) of breach: {r['breach_raw']}", letter]))
            yield RawRecord(
                source_key=f"{r['name']}|{r['reported']}|{r['letter_url'] or r['breach_raw']}",
                payload=r,
                org_name=r["name"],
                event_date=r["start"] if r["start"] and r["start"] <= r["reported"] else None,
                event_precision=r["precision"],
                reported_date=r["reported"],
                url=r["letter_url"] or URL,
                title=f"{r['name']} notified Delaware residents of a breach"
                      + (" (supplemental notice)" if r["follow_up"] else ""),
                body=body or None,
            )

    def extract(self, rec):
        p = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified Delaware DOJ")]
        if (n := p.get("delawareans_affected")) is not None and n > 0:
            facts.append(structured("records_affected", n, 0.9, qualifier="US-DE",
                                    evidence=f"Potentially affected Delaware residents: {p['affected_raw']}"))
        return facts
