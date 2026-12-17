"""Have I Been Pwned breach catalogue (public endpoint, no key; CC BY 4.0).

Covers breaches whose data surfaced publicly. PwnCount counts unique email
addresses, not people, so records facts are qualified "accounts".
"""

from bs4 import BeautifulSoup

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from ..normalize import country_from_domain, iso_date
from .base import Source, structured

URL = "https://haveibeenpwned.com/api/v3/breaches"

# HIBP data class -> our data_type slug (unlisted classes pass through slugified).
_DATA_TYPES = {
    "Email addresses": "email",
    "Passwords": "credentials",
    "Usernames": "credentials",
    "Names": "name",
    "Phone numbers": "phone",
    "Physical addresses": "address",
    "Dates of birth": "dob",
    "Credit cards": "payment_card",
    "Partial credit card data": "payment_card",
    "Bank account numbers": "financial",
    "Government issued IDs": "government_id",
    "Social security numbers": "government_id",
    "Passport numbers": "government_id",
    "Health insurance information": "health",
    "Medical records": "health",
    "IP addresses": "ip_address",
}


class HIBP(Source):
    name = "hibp"
    description = "Have I Been Pwned breach catalogue"
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        for b in http.get(URL, min_interval=2).json():
            # Spam lists, fabricated breaches and stealer-log corpora aren't breaches of the named org.
            if b.get("IsSpamList") or b.get("IsFabricated") or b.get("IsMalware") or b.get("IsStealerLog"):
                continue
            if b["BreachDate"] < START_DATE:
                continue
            if since and (b.get("ModifiedDate") or b["AddedDate"])[:10] < cutoff:
                continue
            yield RawRecord(
                source_key=b["Name"],
                payload=b,
                org_name=b["Title"],
                org_domain=b.get("Domain") or None,
                event_date=iso_date(b["BreachDate"]),
                reported_date=iso_date(b["AddedDate"]),
                url=f"https://haveibeenpwned.com/Breach/{b['Name']}",
                title=f"{b['Title']} breach",
                body=BeautifulSoup(b.get("Description") or "", "lxml").get_text(" ", strip=True),
            )

    def extract(self, rec):
        b = rec.payload
        facts = []
        if b.get("PwnCount"):
            facts.append(structured("records_affected", int(b["PwnCount"]), 0.9, qualifier="accounts"))
        for dc in b.get("DataClasses") or []:
            slug = _DATA_TYPES.get(dc, dc.lower().replace(" ", "_"))
            facts.append(structured("data_type", slug, 0.9))
        if cc := country_from_domain(rec.org_domain):
            facts.append(structured("country", cc, 0.4, evidence=f"ccTLD of {rec.org_domain}"))
        return facts
