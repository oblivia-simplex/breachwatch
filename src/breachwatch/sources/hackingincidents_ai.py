"""hackingincidents.ai: a graded ledger of attacks where AI use is known or suspected.

Most entries are campaigns ("organizations across 11 countries") rather than a
single victim, so this is treated like news: entries attach to an incident when
they name its victim (via the LLM or the headline) and otherwise stand alone in
the dashboard's AI-operations panel. Each entry carries the ledger's own
evidence grade, which maps directly to our ai_involvement levels.
"""

import re

from .. import http
from ..config import START_DATE
from ..models import RawRecord
from ..normalize import iso_date
from .base import Source, structured

URL = "https://hackingincidents.ai/incidents.json"

# Ledger grade -> (ai_involvement value, confidence)
_GRADES = {"CONFIRMED": ("confirmed", 0.9), "STRONG": ("confirmed", 0.7), "SUSPECTED": ("suspected", 0.6)}
_ANONYMOUS = ("unnamed", "unidentified", "unattributed", "unknown", "not stated", "affiliates of")
_AUTONOMY = {"assist": "centaur", "semi-autonomous": "agent_led", "autonomous": "autonomous"}
_ROLES = {"agentic-intrusion": "intrusion_ops", "malware-dev": "malware_dev", "exploit-dev": "exploit_dev",
          "vuln-research": "exploit_dev", "malware-runtime-llm": "runtime_llm_malware",
          "social-engineering": "social_engineering", "phishing-content": "social_engineering",
          "deepfake": "deepfake", "recon": "recon", "data-analysis": "data_analysis",
          "ops-automation": "ops_automation", "evasion": "ops_automation", "agent-hijack": "agent_hijack",
          "llmjacking": "llmjacking"}
_STATE_LINK = {"nation-state": "state_sponsored", "criminal": "criminal", "hacktivist": "hacktivist"}
# Placeholder model names ("Unnamed LLM", "unspecified voice-clone tool") name no tool.
_GENERIC_TOOL = re.compile(r"^(unnamed|unspecified|unknown|custom|generic)\b", re.I)
# Spelling variants across ledger entries -> one display name.
_TOOL_NAMES = {"google gemini": "Gemini", "hermes agent": "Hermes", "hexstrike-ai mcp": "HexStrike-AI",
               "cyberstrike": "CyberStrikeAI"}


def ai_tools(r: dict) -> list[str]:
    names = [*r.get("models", []), *r.get("enrichment", {}).get("harness", {}).get("names", [])]
    out = []
    for n in names:
        n = re.sub(r"\s*\(.*\)$", "", n).strip()  # "ChatGPT (OpenAI services)" -> "ChatGPT"
        n = _TOOL_NAMES.get(n.lower(), n)
        if n and not _GENERIC_TOOL.match(n) and n not in out:
            out.append(n)
    return out


def _month_start(date: str) -> str | None:
    return iso_date(date + "-01" if len(date) == 7 else date)


class HackingIncidentsAI(Source):
    name = "hackingincidents_ai"
    description = "hackingincidents.ai ledger of AI-involved attacks"
    is_news = True
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        for r in http.get(URL, min_interval=2).json()["incidents"]:
            event = _month_start(r["date"])
            reported = iso_date(r.get("disclosed")) or event
            if (reported or "") < cutoff:
                continue
            url = next((s["url"] for s in r["sources"] if s.get("primary")), None) or (
                r["sources"][0]["url"] if r["sources"] else None)
            yield RawRecord(
                source_key=r["id"],
                payload=r,
                event_date=event,
                event_precision="month" if len(r["date"]) == 7 else "day",
                reported_date=reported,
                url=f"https://hackingincidents.ai/incident/{r['id']}/",
                title=r["title"],
                body="\n\n".join(filter(None, [f"Targets: {r['targets']}", r["summary"], r.get("quote"),
                                               f"Outcome: {r['outcome']}" if r.get("outcome") else None,
                                               f"Primary source: {url}" if url else None])),
            )

    def extract(self, rec):
        r = rec.payload
        facts = []
        if grade := _GRADES.get(r["confidence"]):
            facts.append(structured("ai_involvement", grade[0], grade[1],
                                    evidence=f"hackingincidents.ai grade {r['confidence']}: {r['confidence_reason']}"))
        actor = (r.get("actor") or "").strip()
        if actor and not actor.lower().startswith(_ANONYMOUS):
            facts.append(structured("threat_actor", actor, 0.7, qualifier="reported"))
        roles = set(r["ai_role"])
        if roles & {"phishing-content", "social-engineering"} and "agentic-intrusion" not in roles:
            facts.append(structured("initial_access", "phishing", 0.4, qualifier="inferred",
                                    evidence=f"AI roles: {', '.join(r['ai_role'])}"))
        if "supply-chain" in roles:
            facts.append(structured("third_party", "software_supply_chain", 0.7, evidence="AI roles include supply-chain"))
        if roles & {"fraud", "deepfake"} and not roles & {"agentic-intrusion", "malware-dev", "exploit-dev"}:
            facts.append(structured("attack_type", "fraud", 0.5))
        if r.get("confidence") in _GRADES:
            if autonomy := _AUTONOMY.get(r.get("autonomy")):
                facts.append(structured("ai_autonomy", autonomy, 0.8, evidence=f"ledger autonomy: {r['autonomy']}"))
            for role in sorted({_ROLES[x] for x in r["ai_role"] if x in _ROLES}):
                facts.append(structured("ai_role", role, 0.8))
            for tool in ai_tools(r):
                facts.append(structured("ai_tool", tool, 0.8))
        # The ledger records the alleged nexus and how it was established; language or
        # infrastructure hints alone are kept, but weakly.
        enr = r.get("enrichment", {})
        basis = enr.get("country_basis")
        if basis in ("attributed", "language-or-infrastructure"):
            for code in enr.get("countries", []):
                facts.append(structured(
                    "attribution", code, 0.7 if basis == "attributed" else 0.3,
                    qualifier=_STATE_LINK.get(r.get("actor_type"), ""),
                    evidence=f"hackingincidents.ai ({basis}): {r.get('nexus') or ''}"))
        return facts
