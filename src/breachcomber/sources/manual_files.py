"""Import breach lists a person downloaded by hand from state portals that bar scripts.

Some states publish a breach list but block or forbid automated access (a
robots.txt disallow, a firewall that refuses non-browser clients, or terms that
call automated access unauthorized). Breachcomber doesn't work around those. A
person can instead open the page in their own browser, save it, and drop the file
into data/manual/<source name>/; the source module then reads every file there.
Nothing is fetched from the state's site, not even the letters the list links to.

Accepted files: .html/.htm (the page saved from the browser, "Webpage, HTML
only" is enough), .csv and .xlsx (when the site offers an export). Each table's
header row is found by matching column names against the source's aliases, so
column order and small wording changes don't matter. Rows are de-duplicated
across files, so keep old files when adding newer downloads (Texas drops notices
from its list after a year).

An empty or missing directory yields nothing and logs nothing.
"""

import csv
import io
import logging
import re
import zipfile
from urllib.parse import urljoin
from datetime import date, timedelta
from pathlib import Path

from bs4 import BeautifulSoup
from lxml import etree

from ..config import DATA_DIR, START_DATE
from ..models import RawRecord
from .base import Source, structured
from .notice_letters import date_span, mdy

log = logging.getLogger("breachcomber.sources")

MANUAL_DIR = DATA_DIR / "manual"
SUFFIXES = (".html", ".htm", ".csv", ".xlsx")
MAX_FILE = 50 * 1024 * 1024


def manual_dir(source: str) -> Path:
    return MANUAL_DIR / source


def files(source: str) -> list[Path]:
    d = manual_dir(source)
    if not d.is_dir():
        return []
    return sorted(p for p in d.iterdir() if p.is_file() and p.suffix.lower() in SUFFIXES
                  and p.stat().st_size <= MAX_FILE)


# --- table readers ------------------------------------------------------------------

def html_tables(data: bytes) -> list[list[list[str]]]:
    soup = BeautifulSoup(data, "lxml")
    tables = []
    for t in soup.find_all("table"):
        rows = [[" ".join(c.get_text(" ", strip=True).split()) for c in tr.find_all(["th", "td"])]
                for tr in t.find_all("tr")]
        tables.append([r for r in rows if any(r)])
    if not tables:
        tables = [link_list(soup)]
    return tables


_DATED_LINK = re.compile(r"^(\d{1,2}[./-]\d{1,2}[./-]\d{2,4})\s+(.+)$")


def link_list(soup: BeautifulSoup) -> list[list[str]]:
    """Some portals (Rhode Island) list notices as links, "01.03.25 Norwex USA Data Breach",
    instead of a table; read them as a Date | Organization name | Link table."""
    out = [["Date", "Organization name", "Link"]]
    for a in soup.find_all("a", href=True):
        m = _DATED_LINK.match(" ".join(a.get_text(" ", strip=True).split()))
        if m:
            out.append([m.group(1), m.group(2), a["href"]])
    return out


def csv_tables(data: bytes) -> list[list[list[str]]]:
    text = data.decode("utf-8-sig", errors="replace")
    return [[[c.strip() for c in row] for row in csv.reader(io.StringIO(text)) if any(c.strip() for c in row)]]


_NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
_XML = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)


def _col(ref: str) -> int:
    n = 0
    for ch in re.match(r"[A-Z]+", ref).group(0):
        n = n * 26 + ord(ch) - 64
    return n - 1


def xlsx_tables(data: bytes) -> list[list[list[str]]]:
    """Cell text of every worksheet (shared and inline strings, numbers as written)."""
    tables = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        def read(name):
            info = z.getinfo(name)
            if info.file_size > MAX_FILE:  # zip bomb guard
                raise ValueError(f"{name} too large")
            return etree.fromstring(z.read(name), _XML)

        names = z.namelist()
        shared = []
        if "xl/sharedStrings.xml" in names:
            shared = ["".join(si.itertext()) for si in read("xl/sharedStrings.xml").findall("m:si", _NS)]
        for sheet in sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n)):
            rows = []
            for row in read(sheet).iterfind(".//m:sheetData/m:row", _NS):
                cells: dict[int, str] = {}
                for c in row.findall("m:c", _NS):
                    v, kind = c.find("m:v", _NS), c.get("t")
                    if kind == "s" and v is not None:
                        text = shared[int(v.text)]
                    elif kind == "inlineStr":
                        text = "".join(c.find("m:is", _NS).itertext())
                    else:
                        text = v.text if v is not None else ""
                    cells[_col(c.get("r", "A"))] = " ".join((text or "").split())
                if cells:
                    rows.append([cells.get(i, "") for i in range(max(cells) + 1)])
            tables.append([r for r in rows if any(r)])
    if not tables:
        tables = [link_list(soup)]
    return tables


_DATED_LINK = re.compile(r"^(\d{1,2}[./-]\d{1,2}[./-]\d{2,4})\s+(.+)$")


def link_list(soup: BeautifulSoup) -> list[list[str]]:
    """Some portals (Rhode Island) list notices as links, "01.03.25 Norwex USA Data Breach",
    instead of a table; read them as a Date | Organization name | Link table."""
    out = [["Date", "Organization name", "Link"]]
    for a in soup.find_all("a", href=True):
        m = _DATED_LINK.match(" ".join(a.get_text(" ", strip=True).split()))
        if m:
            out.append([m.group(1), m.group(2), a["href"]])
    return out


def tables(path: Path) -> list[list[list[str]]]:
    data = path.read_bytes()
    try:
        if path.suffix.lower() == ".csv":
            return csv_tables(data)
        if path.suffix.lower() == ".xlsx":
            return xlsx_tables(data)
        return html_tables(data)
    except Exception as e:  # noqa: BLE001 - a bad download shouldn't stop the run
        log.warning("unreadable manual file %s: %r", path.name, e)
        return []


# --- rows ---------------------------------------------------------------------------

# Portals mark re-filed notices in the name: "Conduent Business Services, LLC (revised submission)".
_NOTICE_LABEL = re.compile(r"\s*\((?:revised|amended|updated|supplemental)(?: submission| notice)?\)\s*$", re.I)


def to_date(text: str | None) -> str | None:
    """ISO date from "12/09/2026", "2026-12-09", "December 9, 2026", an Excel serial, or
    the first date of a range; None for blanks and notes."""
    # Oregon fills unknown dates with "1/1/0001" (a blank .NET date) or "1/1/2001", sometimes
    # ahead of the real one: "1/1/0001, 7/16/2026 - 7/23/2026".
    s = re.sub(r"\b0?1/0?1/[02]001\b\s*(?:-\s*0?1/0?1/[02]001\b)?[,;]?", "", text or "").strip()
    if not s:
        return None
    if re.fullmatch(r"\d{5}(\.\d+)?", s):  # Excel date serial
        n = int(float(s))
        return (date(1899, 12, 30) + timedelta(days=n)).isoformat() if 20000 < n < 80000 else None
    if m := re.match(r"(\d{4})-(\d{2})-(\d{2})", s):
        try:
            return date(int(m[1]), int(m[2]), int(m[3])).isoformat()
        except ValueError:
            return None
    if m := re.fullmatch(r"(\d{1,2})\.(\d{1,2})\.(\d{2}|\d{4})", s):  # US order with dots: "01.03.25"
        try:
            return date(int(m[3]) + (2000 if len(m[3]) == 2 else 0), int(m[1]), int(m[2])).isoformat()
        except ValueError:
            return None
    found = mdy(s) or date_span(s)[0]
    return found if found and found >= "1990" else None


def _norm(h: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9()]+", " ", h.lower()).split())


def header_map(header: list[str], columns: dict[str, tuple[str, ...]]) -> dict[str, int]:
    """{field: column index}: fields in the order given, aliases in priority order (a
    specific "date reported" before a bare "reported"), each column used once."""
    heads = [_norm(h) for h in header]
    found, used = {}, set()
    for field, aliases in columns.items():
        for a in aliases:
            i = next((i for i, h in enumerate(heads) if i not in used and _norm(a) in h), None)
            if i is not None:
                found[field] = i
                used.add(i)
                break
    return found


def rows(source: str, columns: dict[str, tuple[str, ...]]) -> list[dict]:
    """Rows of every table in data/manual/<source>/ whose header has a "name" column.

    Each row: {field: cell text} for the matched columns, plus "_file" and "_cells"
    (the whole row joined, for evidence). Exact repeats across files are dropped."""
    out, seen = [], set()
    for path in files(source):
        matched = False
        for table in tables(path):
            for h, header in enumerate(table[:15]):
                cols = header_map(header, columns)
                if "name" in cols and len(cols) >= 2:
                    break
            else:
                continue
            matched = True
            for cells in table[h + 1:]:
                r = {f: cells[i].strip() if i < len(cells) else "" for f, i in cols.items()}
                if not r["name"] or _norm(r["name"]) == _norm(header[cols["name"]]):
                    continue  # blank or a repeated header row
                key = tuple(sorted(r.items()))
                if key in seen:
                    continue
                seen.add(key)
                out.append({**r, "_file": path.name, "_cells": " | ".join(c for c in cells if c)})
        if not matched:  # a file was given but nothing in it looks like the list
            log.warning("%s: no table in %s has the expected columns", source, path.name)
    return out


# --- source base --------------------------------------------------------------------

# Free-text "information affected" cells -> data_type slugs (as hibp.py uses them).
DATA_TYPES = [
    (re.compile(r"social security|\bssn\b|driver|passport|government|tax ?id|taxpayer", re.I), "government_id"),
    (re.compile(r"medical|health|diagnos|treatment|prescri", re.I), "health"),
    (re.compile(r"financial|bank account|account number|routing", re.I), "financial"),
    (re.compile(r"credit card|debit card|payment card|card number", re.I), "payment_card"),
    (re.compile(r"password|username|login credential", re.I), "credentials"),
]


def data_types(text: str | None) -> list[str]:
    return sorted({slug for rx, slug in DATA_TYPES if rx.search(text or "")})


class ManualPortal(Source):
    """A state list imported from files in data/manual/<name>/ (see module docstring).

    Subclasses set name, state ("TX"), agency, page and columns: {field: header
    aliases} for name (required), reported, breach, residents, total, information.
    """

    state = ""
    agency = ""
    page = ""
    columns: dict[str, tuple[str, ...]] = {}
    # Words a portal appends to the organization's name ("Data Breach"), stripped for matching.
    name_suffix = re.compile(r"(?!)")

    def fetch(self, since):
        # `since` is ignored: a file dropped in today can hold notices from any date,
        # and reading local files costs nothing. Unchanged records aren't rewritten.
        seen = set()
        for r in rows(self.name, self.columns):
            name = self.name_suffix.sub("", _NOTICE_LABEL.sub("", r["name"])).strip().rstrip(",")
            reported, breach = to_date(r.get("reported")), to_date(r.get("breach"))
            if not reported or reported < START_DATE:
                continue
            if breach and breach > reported:
                breach = None  # typo or a "discovered" date; don't claim it
            key = f"{name}|{reported}|{breach or ''}"
            if key in seen:
                continue
            seen.add(key)
            payload = {k: v for k, v in r.items() if not k.startswith("_")}
            payload.update(file=r["_file"], row=r["_cells"], reported_iso=reported, breach_iso=breach,
                           residents_n=count_cell(r.get("residents")), total_n=count_cell(r.get("total")))
            yield RawRecord(
                source_key=key,
                payload=payload,
                org_name=name,
                event_date=breach,
                reported_date=reported,
                url=urljoin(self.page, r["link"]) if r.get("link") else self.page,
                title=f"{name} notified {STATES[self.state]} residents of a breach",
            )

    def extract(self, rec):
        p = rec.payload
        ev = f"{self.agency} list ({p.get('file')}): {p.get('row', '')[:300]}"
        facts = [structured("country", "US", 0.3, evidence=f"Notified {self.agency}")]
        if n := p.get("residents_n"):
            facts.append(structured("records_affected", n, 0.9, qualifier=f"US-{self.state}", evidence=ev))
        if n := p.get("total_n"):
            facts.append(structured("records_affected", n, 0.85, qualifier="global", evidence=ev))
        for slug in data_types(p.get("information")):
            facts.append(structured("data_type", slug, 0.8, evidence=ev))
        return facts


STATES = {"TX": "Texas", "ME": "Maine", "OR": "Oregon", "RI": "Rhode Island"}


def count_cell(text: str | None) -> int | None:
    s = re.sub(r"[,\s]", "", text or "")
    return int(s) if s.isdigit() and int(s) > 0 else None
