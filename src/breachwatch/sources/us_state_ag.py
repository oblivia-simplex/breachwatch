"""US state attorney-general breach notification portals.

These list every breach notified to residents of that state, so they are the
most complete record of US-notified breaches. Counts are residents of that
state only (qualifier "US-<state>"), never totals.
"""

import csv
import io

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from ..normalize import iso_date
from .base import Source, structured


class CaliforniaAG(Source):
    name = "ca_ag"
    description = "California AG data breach list"
    URL = "https://oag.ca.gov/privacy/databreach/list-export"

    def fetch(self, since):
        cutoff = since or START_DATE
        text = http.get(self.URL, min_interval=2).text
        for row in csv.DictReader(io.StringIO(text)):
            name = row["Organization Name"].strip()
            reported = iso_date(row["Reported Date"])
            if not reported or reported < cutoff:
                continue
            breach_dates = sorted(filter(None, (iso_date(d) for d in row["Date(s) of Breach  (if known)"].split(","))))
            yield RawRecord(
                # Same org can file several notices on one day for different breach dates.
                source_key=f"{name}|{reported}|{row['Date(s) of Breach  (if known)'].strip()}",
                payload=row,
                org_name=name,
                event_date=breach_dates[0] if breach_dates else None,
                reported_date=reported,
                url="https://oag.ca.gov/privacy/databreach/list",
                title=f"{name} notified California residents of a breach",
            )

    def extract(self, rec):
        # Notification to CA residents doesn't place the breach in the US; weak prior only.
        return [structured("country", "US", 0.3, evidence="Notified California AG")]


_WA_SECTORS = {"Education": "education", "Health": "healthcare", "Government": "government",
               "Finance": "finance", "Non-Profit/Charity": "nonprofit"}
_WA_BUSINESS = {"Telecommunications": "telecom", "Legal": "legal_professional",
                "Professional Services": "legal_professional", "Human Resources": "legal_professional",
                "Manufacturing": "manufacturing", "Construction": "construction_real_estate",
                "Real Estate": "construction_real_estate", "Retail": "retail", "Clothing": "retail",
                "Accessories": "retail", "Cosmetic": "retail", "Consumable": "retail", "Home": "retail",
                "Software": "technology", "Web Services": "technology", "Cryptocurrency": "finance",
                "Hospitality": "hospitality", "Entertainment": "media", "Transportation": "transportation",
                "Shipping": "transportation"}


class WashingtonAG(Source):
    name = "wa_ag"
    description = "Washington AG data breach notifications"
    URL = "https://data.wa.gov/resource/sb4j-ca4h.json"

    def fetch(self, since):
        cutoff = since or START_DATE
        offset = 0
        while True:
            rows = http.get(self.URL, params={
                "$where": f"datesubmitted >= '{cutoff}T00:00:00'",
                "$order": "id", "$limit": 1000, "$offset": offset,
            }).json()
            for r in rows:
                yield RawRecord(
                    source_key=r["id"],
                    payload=r,
                    org_name=r["name"].strip().rstrip(","),
                    event_date=iso_date(r.get("datestart")),
                    reported_date=iso_date(r.get("datesubmitted")),
                    url="https://www.atg.wa.gov/data-breach-notifications",
                    title=f"{r['name'].strip()} notified Washington residents of a breach",
                )
            if len(rows) < 1000:
                return
            offset += 1000

    def extract(self, rec):
        r = rec.payload
        facts = [structured("country", "US", 0.3, evidence="Notified Washington AG")]
        if n := r.get("washingtoniansaffected"):
            facts.append(structured("records_affected", int(n), 0.95, qualifier="US-WA"))
        cause, kind = r.get("databreachcause"), r.get("cyberattacktype")
        ev = f"WA AG: cause={cause}, type={kind}"
        if kind == "Ransomware":
            facts.append(structured("attack_type", "ransomware", 0.9, evidence=ev))
        elif kind == "Phishing":
            facts.append(structured("initial_access", "phishing", 0.8, evidence=ev))
        elif kind == "Skimmers":
            facts.append(structured("attack_type", "fraud", 0.8, evidence=ev))
        elif kind == "Malware":
            facts.append(structured("initial_access", "malware", 0.4, evidence=ev))
        if cause == "Theft or Mistake":
            facts.append(structured("attack_type", "accidental_exposure", 0.5, evidence=ev))
        elif cause == "Unauthorized Access" and not kind:
            facts.append(structured("attack_type", "data_theft", 0.4, evidence=ev))
        if sector := _WA_BUSINESS.get(r.get("businesstype") or "") or _WA_SECTORS.get(r.get("industrytype") or ""):
            facts.append(structured("sector", sector, 0.7))
        return facts
