"""The Uptime Report's tracker of SEC Form 8-K Item 1.05 filings (CC BY 4.0).

Item 1.05 is the "material cybersecurity incident" disclosure required since
18 Dec 2023. The tracker publishes a CSV of every original filing and
amendment, which gives SEC coverage without EDGAR's contact-address
requirement. Attribution: The Uptime Report
(https://theuptimereport.com/sec-cybersecurity-incident-disclosures-8k-item-105/).
"""

import csv
import io
import re

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from ..normalize import iso_date
from .base import Source, structured
from .sec_8k import _US_STATES, sector_from_sic

PAGE = "https://theuptimereport.com/sec-cybersecurity-incident-disclosures-8k-item-105/"
# The CSV lives under a dated uploads path that moves when the tracker is updated.
CSV_LINK = re.compile(r"https://theuptimereport\.com/wp-content/uploads/[^\"'\s]+\.csv")


def parse(text: str, cutoff: str):
    for row in csv.DictReader(io.StringIO(text.lstrip("﻿"))):
        filed = iso_date(row.get("file_date"))
        if not filed or filed < cutoff or not row.get("accession_number"):
            continue
        company = row["company"].strip()
        form = row.get("form", "8-K").strip()
        yield RawRecord(
            source_key=row["accession_number"].strip(),
            payload=row,
            org_name=company,
            reported_date=filed,
            url=row.get("filing_index_url") or None,
            title=f"{company} filed Form {form} Item 1.05 (material cybersecurity incident)",
        )


class SECTracker(Source):
    name = "sec_tracker"
    description = "SEC 8-K Item 1.05 filings (The Uptime Report tracker, CC BY 4.0)"

    def fetch(self, since):
        page = http.get(PAGE, min_interval=2).text
        if not (m := CSV_LINK.search(page)):
            raise RuntimeError("sec_tracker: CSV link not found on tracker page")
        yield from parse(http.get(m.group(0), min_interval=2).text, since or START_DATE)

    def extract(self, rec):
        row = rec.payload
        facts = []
        # Business address in a US state: a registrant's location, not proof of where the breach was.
        if (row.get("business_state") or "").upper() in _US_STATES:
            facts.append(structured("country", "US", 0.6, evidence=f"SEC business address: {row['business_state']}"))
        if sector := sector_from_sic(row.get("sic")):
            facts.append(structured("sector", sector, 0.7, evidence=f"SIC {row['sic']}"))
        return facts
