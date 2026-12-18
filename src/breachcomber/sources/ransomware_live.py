"""ransomware.live: victims posted on ransomware/extortion leak sites.

Each record is a *claim* by a criminal group, so actor and attack-type facts
are high confidence (the group named itself) while the breach itself is
unverified; groups that ransomware.live flags as unreliable get lower scores.
"""

import json
import logging
from datetime import date

import httpx

from .. import http
from ..config import CACHE_DIR, START_DATE
from ..models import RawRecord
from ..normalize import country_code, country_from_domain, domain_of, iso_date
from .base import Source, structured

log = logging.getLogger(__name__)

API = "https://api.ransomware.live/v2"

_SECTORS = {
    "Healthcare": "healthcare",
    "Financial Services": "finance",
    "Government & Defense": "government",
    "Public Sector": "government",
    "Education": "education",
    "Technology": "technology",
    "Retail & E-Commerce": "retail",
    "Consumer Services": "retail",
    "Manufacturing": "manufacturing",
    "Energy & Utilities": "energy",
    "Telecommunication": "telecom",
    "Transportation": "transportation",
    "Transportation/Logistics": "transportation",
    "Hospitality": "hospitality",
    "Hospitality and Tourism": "hospitality",
    "Professional Services": "legal_professional",
    "Business Services": "legal_professional",
    "Media & Entertainment": "media",
    "Construction": "construction_real_estate",
    "Real Estate": "construction_real_estate",
    "Not Found": None,
}

# Groups that publish stolen data without encrypting, per their own branding.
_EXTORTION_ONLY = {"karakurt", "ransomhouse", "bianlian", "lapsus$", "shinyhunters", "worldleaks"}


def _months(start: date, end: date):
    y, m = start.year, start.month
    while (y, m) <= (end.year, end.month):
        yield y, m
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)


class RansomwareLive(Source):
    name = "ransomware_live"
    description = "ransomware.live leak-site victim tracker"

    def __init__(self):
        self._unreliable: set[str] | None = None

    def unreliable_groups(self) -> set[str]:
        if self._unreliable is None:
            # The actor refresh caches this list; only hit the API if it hasn't run.
            cached = CACHE_DIR / "actors" / "ransomware_live_groups.json"
            try:
                groups = json.loads(cached.read_text()) if cached.exists() else http.get(f"{API}/groups").json()
            except httpx.HTTPError as e:
                log.warning("ransomware.live group list unavailable (%r); treating all groups as reliable", e)
                groups = []
            self._unreliable = {
                g["name"] for g in groups
                if any(w in (g.get("description") or "").lower() for w in ("unreliable", "fake", "cannot be verified"))
            }
        return self._unreliable

    def fetch(self, since):
        start = date.fromisoformat(since or START_DATE)
        for y, m in _months(start, date.today()):
            for v in http.get(f"{API}/victims/{y}/{m:02d}", min_interval=3).json():
                attack = iso_date(v.get("attackdate"))
                if since and attack and attack < since:
                    continue
                name = (v.get("victim") or "").strip()
                yield RawRecord(
                    source_key=v.get("url") or f"{v['group']}:{name}",
                    payload=v,
                    org_name=name,
                    org_domain=domain_of(v.get("domain")) or domain_of(name),
                    event_date=attack,
                    reported_date=iso_date(v.get("discovered")) or attack,
                    url=v.get("url"),
                    title=f"{name} listed by {v['group']}",
                    body=v.get("description") or None,
                )

    def extract(self, rec):
        v = rec.payload
        group = v["group"]
        reliable = group not in self.unreliable_groups()
        facts = [
            structured("threat_actor", group, 0.9 if reliable else 0.3, qualifier="claimed",
                       evidence=f"Listed on {group} leak site"),
            structured("attack_type", "data_extortion" if group in _EXTORTION_ONLY else "ransomware",
                       0.7 if reliable else 0.2),
        ]
        if cc := country_code(v.get("country")):
            facts.append(structured("country", cc, 0.8))
        elif cc := country_from_domain(rec.org_domain):
            facts.append(structured("country", cc, 0.4, evidence=f"ccTLD of {rec.org_domain}"))
        if sector := _SECTORS.get(v.get("activity") or ""):
            facts.append(structured("sector", sector, 0.7))
        return facts
