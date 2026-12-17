"""VERIS Community Database (VCDB): publicly reported incidents hand- (and
increasingly AI-) coded in the VERIS schema by the Verizon DBIR team.

Coverage of 2020+ is uneven (heavy on MOVEit, US healthcare and education),
but each record states actions, actors and assets explicitly, which makes it
the best structured source for initial access.
"""

import json
import re
import zipfile
from collections.abc import Iterator

from .. import http
from ..config import CACHE_DIR, START_DATE
from ..models import Fact, RawRecord
from ..normalize import country_code
from .base import Source, structured

ZIP_URL = "https://raw.githubusercontent.com/vz-risk/VCDB/master/data/joined/vcdb.json.zip"
CACHE = CACHE_DIR / "vcdb" / "vcdb.json.zip"

_UNKNOWN = {"", "unknown", "other", "na", "none"}


def _list(node, *path) -> list:
    for key in path:
        node = node.get(key, {}) if isinstance(node, dict) else {}
    if isinstance(node, list):
        return [v for v in node if v not in (None, "")]
    return [node] if node not in (None, "", {}) else []


_STATE_LINK = {"Nation-state": "state_sponsored", "State-affiliated": "state_affiliated",
               "Organized crime": "criminal", "Activist": "hacktivist"}


def _known(values) -> list:
    return [v for v in values if str(v).strip().lower() not in _UNKNOWN]


# NAICS prefix -> sector. Longest prefix wins.
_NAICS = {
    "11": "other", "21": "energy", "22": "energy", "23": "construction_real_estate",
    "31": "manufacturing", "32": "manufacturing", "33": "manufacturing",
    "42": "retail", "44": "retail", "45": "retail",
    "48": "transportation", "49": "transportation",
    "51": "technology", "5111": "media", "5131": "media", "512": "media", "515": "media",
    "516": "media", "517": "telecom",
    "52": "finance", "53": "construction_real_estate",
    "54": "legal_professional", "5415": "technology",
    "55": "other", "56": "other", "61": "education",
    "62": "healthcare", "624": "nonprofit",
    "71": "hospitality", "72": "hospitality",
    "81": "other", "8132": "nonprofit", "8133": "nonprofit", "8134": "nonprofit", "8139": "nonprofit",
    "92": "government",
}


def sector_from_naics(code) -> str | None:
    code = str(code or "")
    for n in range(len(code), 1, -1):
        if code[:n] in _NAICS:
            return _NAICS[code[:n]]
    return None


def initial_access(inc: dict) -> list[tuple[str, float, str]]:
    """(slug, confidence, evidence) for each access vector the VERIS coding implies.

    Only "how they got in" varieties are mapped. Post-compromise actions
    (Backdoor, C2, Remote injection, Export data) and Extortion say nothing
    about access and are ignored.
    """
    action = inc.get("action", {})
    out = []
    hack_var = set(_list(action, "hacking", "variety"))
    hack_vec = set(_list(action, "hacking", "vector"))
    if hack_var & {"Exploit vuln", "SQLi", "Path traversal", "XSS", "Integer overflows", "Buffer overflow",
                   "Forced browsing", "RFI", "Format string attack", "OS commanding"}:
        out.append(("vuln_exploit", 0.8, f"hacking.variety={sorted(hack_var)}"))
    if "Exploit misconfig" in hack_var:
        out.append(("misconfiguration", 0.75, "hacking.variety=Exploit misconfig"))
    if "Use of stolen creds" in hack_var:
        out.append(("stolen_credentials", 0.8, "hacking.variety=Use of stolen creds"))
    if "Brute force" in hack_var:
        out.append(("brute_force", 0.8, "hacking.variety=Brute force"))

    social_var = set(_list(action, "social", "variety"))
    if social_var & {"Phishing", "Pretexting", "Forgery", "Influence", "Baiting"}:
        out.append(("phishing", 0.8, f"social.variety={sorted(social_var)}"))
    mal_vec = set(_list(action, "malware", "vector"))
    if mal_vec & {"Email attachment", "Email link", "Email unknown", "Email"}:
        out.append(("phishing", 0.7, f"malware.vector={sorted(mal_vec)}"))
    if mal_vec & {"Web drive-by", "Web download", "Web application - download", "Removable media"}:
        out.append(("malware", 0.6, f"malware.vector={sorted(mal_vec)}"))

    vectors = hack_vec | set(_list(action, "social", "vector")) | mal_vec
    if "Partner" in vectors or "Software update" in mal_vec or "partner" in inc.get("actor", {}):
        out.append(("supply_chain", 0.6, "vector/actor=Partner"))

    error_var = set(_list(action, "error", "variety"))
    if error_var & {"Misconfiguration", "Publishing error"}:
        out.append(("misconfiguration", 0.8, f"error.variety={sorted(error_var)}"))
    if error_var & {"Loss", "Disposal error"} or set(_list(action, "physical", "variety")) & {"Theft", "Skimmer", "Tampering"}:
        out.append(("physical", 0.75, "physical/error loss"))
    if "misuse" in action and "internal" in inc.get("actor", {}):
        out.append(("insider", 0.75, f"misuse.variety={_list(action, 'misuse', 'variety')}"))
    return out


def third_party(inc: dict) -> list[tuple[str, float, str]]:
    """(kind, confidence, evidence) for third-party involvement the VERIS coding states."""
    action = inc.get("action", {})
    vectors = set()
    for k in ("hacking", "social", "malware"):
        vectors |= set(_list(action, k, "vector"))
    out = []
    if "Software update" in _list(action, "malware", "vector"):
        out.append(("software_supply_chain", 0.8, "malware.vector=Software update"))
    if vectors & {"Partner", "3rd party desktop"}:
        # Hacking via a partner's connection or credentials.
        out.append(("msp_it_provider", 0.7, f"vector={sorted(vectors & {'Partner', '3rd party desktop'})}"))
    if "partner" in inc.get("actor", {}):
        out.append(("vendor_breach", 0.7, "actor=Partner"))
    secondary = inc.get("victim", {}).get("secondary", {})
    if secondary.get("victim_id") or secondary.get("amount"):
        # This victim is a vendor whose breach reached its own customers.
        out.append(("vendor_breach", 0.6, "victim.secondary present"))
    return out


def attack_type(inc: dict) -> tuple[str, float] | None:
    action = inc.get("action", {})
    if "Ransomware" in _list(action, "malware", "variety"):
        return "ransomware", 0.85
    if "Skimmer" in _list(action, "physical", "variety"):
        return "fraud", 0.8
    if "Extortion" in _list(action, "social", "variety"):
        return "data_extortion", 0.75
    if "error" in action and not {"hacking", "malware", "social", "misuse"} & action.keys():
        return "accidental_exposure", 0.8
    return None


def event_date(inc: dict) -> str | None:
    t = inc.get("timeline", {}).get("incident", {})
    if not t.get("year"):
        return None
    return f"{t['year']:04d}-{t.get('month') or 1:02d}-{t.get('day') or 1:02d}"


def event_precision(inc: dict) -> str:
    t = inc.get("timeline", {}).get("incident", {})
    return "day" if t.get("day") else "month" if t.get("month") else "year"


def to_record(inc: dict) -> RawRecord:
    victim = inc.get("victim", {})
    refs = [r.strip() for r in re.split(r"[;\s]+", inc.get("reference", "") or "") if r.startswith("http")]
    chain = [step.get("summary") for step in inc.get("plus", {}).get("event_chain", []) if step.get("summary")]
    body = "\n".join(filter(None, [inc.get("summary"), *(f"- {s}" for s in chain)]))
    return RawRecord(
        # Neither incident_id nor master_id is unique on its own.
        source_key=f"{inc['incident_id']}:{inc.get('plus', {}).get('master_id', '')}".lower(),
        payload=inc,
        org_name=victim.get("victim_id") if str(victim.get("victim_id", "")).lower() not in _UNKNOWN else None,
        event_date=event_date(inc),
            event_precision=event_precision(inc),
        reported_date=None,  # VCDB records when it was coded, not when it was disclosed
        url=refs[0] if refs else None,
        title=f"VCDB: {victim.get('victim_id', 'Unknown victim')}",
        body=body or None,
    )


def load_incidents(path=CACHE) -> list[dict]:
    with zipfile.ZipFile(path) as z:
        return [inc for name in z.namelist() if name.endswith(".json") for inc in json.loads(z.read(name))]


class VCDB(Source):
    name = "vcdb"
    description = "VERIS Community Database (structured incident coding)"
    narrative = True

    def fetch(self, since: str | None) -> Iterator[RawRecord]:
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_bytes(http.get(ZIP_URL).content)
        start_year = int(START_DATE[:4])
        for inc in load_incidents():
            year = inc.get("timeline", {}).get("incident", {}).get("year") or 0
            if year < start_year:
                continue
            if since and (inc.get("plus", {}).get("modified") or "")[:10] < since:
                continue
            yield to_record(inc)

    def extract(self, rec: RawRecord) -> list[Fact]:
        inc = rec.payload
        facts = []
        for slug, conf, ev in initial_access(inc):
            facts.append(structured("initial_access", slug, conf, evidence=ev))
        for kind, conf, ev in third_party(inc):
            facts.append(structured("third_party", kind, conf, evidence=ev))
        if at := attack_type(inc):
            facts.append(structured("attack_type", at[0], at[1]))
        for cve in re.findall(r"CVE-\d{4}-\d{4,}", " ".join(_list(inc, "action", "hacking", "cve"))):
            facts.append(structured("cve", cve.upper(), 0.9))
        for name in _known(_list(inc, "actor", "external", "name")):
            if not str(name).isdigit():
                facts.append(structured("threat_actor", name, 0.8))
        # VERIS coders' attribution of the external actor (often from the group's name alone).
        varieties = set(_list(inc, "actor", "external", "variety"))
        link = next((v for k, v in _STATE_LINK.items() if k in varieties), "")
        for c in _known(_list(inc, "actor", "external", "country")):
            if code := country_code(c):
                facts.append(structured("attribution", code, 0.6, qualifier=link,
                                        evidence="VERIS Community Database coders: actor.external.country"))
        for c in _known(_list(inc, "victim", "country")):
            if code := country_code(c):
                facts.append(structured("country", code, 0.85))
        if sector := sector_from_naics(inc.get("victim", {}).get("industry")):
            facts.append(structured("sector", sector, 0.8))
        conf_attr = inc.get("attribute", {}).get("confidentiality", {})
        if isinstance(conf_attr.get("data_total"), int) and conf_attr["data_total"] > 0:
            facts.append(structured("records_affected", conf_attr["data_total"], 0.8, qualifier="records"))
        for variety in _known(d.get("variety") for d in conf_attr.get("data", [])):
            facts.append(structured("data_type", variety.lower().replace(" ", "_"), 0.8))
        impact = inc.get("impact", {})
        if impact.get("overall_amount") and impact.get("iso_currency_code", "USD") == "USD":
            facts.append(structured("cost_usd", float(impact["overall_amount"]), 0.7, qualifier="reported"))
        return facts
