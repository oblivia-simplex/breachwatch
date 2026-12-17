"""Core data types shared by sources, enrichment and resolution."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RawRecord:
    """One item as published by a source, before any interpretation.

    `source_key` must be stable across fetches so re-ingesting updates the
    same row. Dates are ISO `YYYY-MM-DD` strings or None.
    """

    source_key: str
    payload: dict[str, Any]
    org_name: str | None = None
    org_domain: str | None = None
    event_date: str | None = None  # when the breach happened / attack was posted
    # "day", "month" or "year": sources often give only a month or year, which
    # event_date fills with 01s; timing logic must not read that as a real day.
    event_precision: str = "day"
    reported_date: str | None = None  # when it was disclosed or published
    url: str | None = None
    title: str | None = None
    body: str | None = None  # free text for rule / LLM extraction


@dataclass
class Fact:
    """A single claim about the incident a source record describes.

    `field` is one of FIELDS. `value` is normalized (taxonomy slug, canonical
    actor name, ISO country code, integer/decimal as string). `qualifier`
    refines the value, e.g. the scope of a records count ("global",
    "US-WA") or the kind of cost ("reported", "ransom_paid", "fine").
    """

    field: str
    value: str
    method: str  # "structured" | "rule" | "llm"
    confidence: float
    qualifier: str = ""
    evidence: str | None = None


FIELDS = (
    "initial_access",
    "attack_type",
    "cve",
    "ai_involvement",
    "threat_actor",
    "records_affected",
    "cost_usd",
    "country",
    "sector",
    "data_type",
    "third_party",  # THIRD_PARTY slug
    "ai_autonomy",  # AI_AUTONOMY slug
    "ai_role",  # AI_ROLE slug
    "ai_tool",  # named AI model, agent or attack framework
    "attribution",  # ISO country the attackers are attributed to; qualifier = STATE_LINK slug;
    # evidence starts with "<attributor>:" so the attributing party stays visible
    "org_name",  # victim named in narrative text (news), used to attach it to an incident
    "summary",  # one-paragraph incident summary (LLM)
)


@dataclass
class Incident:
    id: str
    org_name: str
    org_key: str
    org_domain: str | None = None
    event_date: str | None = None
    reported_date: str | None = None
    country: str | None = None
    sector: str | None = None
    initial_access: str | None = None
    initial_access_confidence: float | None = None
    initial_access_basis: str | None = None  # "reported" (stated by a source) | "inferred" (proxy only)
    attack_type: str | None = None
    cves: list[str] = field(default_factory=list)
    third_party: str | None = None
    third_party_basis: str | None = None
    campaign: str | None = None  # known mass third-party/supply-chain campaign
    exploit_timing: str | None = None  # "zero_day" | "n_day"
    ai_involvement: str = "none_reported"
    threat_actors: list[str] = field(default_factory=list)
    records_affected: int | None = None
    records_scope: str | None = None
    cost_usd: float | None = None
    cost_kind: str | None = None
    data_types: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    summary: str | None = None
