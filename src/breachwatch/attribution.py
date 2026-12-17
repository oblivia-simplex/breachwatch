"""Who attackers are attributed to, and by whom.

Attribution is a claim someone makes, so each claim keeps its attributor, the
attributor's country and type. Actor-level claims come from
reference/actor_attribution.csv (researched from governments, vendors and
press in several countries and languages) and, for actors it doesn't cover,
from the MISP threat-actor galaxy. Incident-level claims come from facts
(field "attribution") extracted from each incident's own sources.
"""

import csv
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .config import DB_PATH, ROOT
from .enrich.actors import canonicalize

CSV_PATH = ROOT / "reference" / "actor_attribution.csv"
STATE_BACKED = ("state_sponsored", "state_affiliated")
OFFICIAL = ("government", "intergovernmental")

SCHEMA = """
CREATE TABLE IF NOT EXISTS actor_attribution (
    actor TEXT NOT NULL,              -- canonical actor name
    country TEXT,                     -- ISO 3166-1 alpha-2, NULL if the claim names none
    state_link TEXT,                  -- taxonomy.STATE_LINK slug or NULL
    scope TEXT NOT NULL DEFAULT 'group', -- group | individual (a charged member's nationality) | affiliate
    attributor TEXT NOT NULL,
    attributor_country TEXT,          -- ISO alpha-2, "INT" for intergovernmental
    attributor_type TEXT,             -- government | intergovernmental | vendor | researcher | media | community
    language TEXT,
    date TEXT,
    basis TEXT,
    source_url TEXT,
    quote TEXT,
    origin TEXT NOT NULL              -- "reference" | "misp"
);
CREATE INDEX IF NOT EXISTS actor_attribution_actor ON actor_attribution (actor);
"""


def load(conn: sqlite3.Connection, db_path=DB_PATH) -> int:
    """Rebuild actor_attribution from the reference CSV plus MISP countries. Returns rows."""
    if "scope" not in {r[1] for r in conn.execute("PRAGMA table_info(actor_attribution)")}:
        conn.execute("DROP TABLE IF EXISTS actor_attribution")  # rebuilt below; pre-scope layout
    conn.executescript(SCHEMA)
    conn.execute("DELETE FROM actor_attribution")
    researched = set()
    if CSV_PATH.exists():
        with CSV_PATH.open(newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                actor = canonicalize(r["actor"], db_path) if r.get("in_incidents") == "yes" else r["actor"]
                researched.add(actor)
                conn.execute(
                    "INSERT INTO actor_attribution VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'reference')",
                    (actor, (r["attributed_country"] or "").upper() or None,
                     r["state_link"] if r["state_link"] not in ("", "unknown") else None, r.get("scope") or "group",
                     r["attributor"], r["attributor_country"] or None, r["attributor_type"] or None,
                     r.get("language") or None, r.get("date") or None, r.get("basis") or None,
                     r.get("source_url") or None, r.get("quote") or None),
                )
    # MISP's country field (largely the CFR cyber-operations tracker) for actors the
    # reference file doesn't cover; where it does, its sourced claims replace MISP's.
    for a in conn.execute("SELECT canonical, kind, country FROM actors WHERE country IS NOT NULL AND country != ''"):
        if a["canonical"] in researched:
            continue
        conn.execute(
            "INSERT INTO actor_attribution VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'misp')",
            (a["canonical"], a["country"].upper(), "state_sponsored" if a["kind"] == "apt" else None, "group",
             "MISP threat-actor galaxy", None, "community", "en", None, None,
             "https://github.com/MISP/misp-galaxy", None),
        )
    conn.commit()
    return conn.execute("SELECT count(*) FROM actor_attribution").fetchone()[0]


@dataclass
class Attribution:
    country: str | None = None
    state_link: str | None = None
    # How well supported a state link is: "official" (a government or intergovernmental
    # body says so), "multiple" (two or more independent attributors), "single".
    state_basis: str | None = None
    basis: str | None = None  # "incident" (the incident's own sources) | "actor" (the named group's attribution)
    contested: bool = False  # attributors name different countries
    attributors: list[dict] = field(default_factory=list)  # {name, country, type}


def _summarize(rows, basis: str) -> Attribution:
    """rows: dicts with country, state_link, attributor, attributor_country, attributor_type."""
    by_country = defaultdict(set)
    for r in rows:
        if r["country"]:
            by_country[r["country"]].add(r["attributor"])
    out = Attribution(basis=basis)
    if by_country:
        out.country = max(by_country, key=lambda c: (len(by_country[c]), c))
        out.contested = len(by_country) > 1
    backed = [r for r in rows if r["state_link"] in STATE_BACKED]
    if backed:
        links = Counter(r["state_link"] for r in backed)
        out.state_link = links.most_common(1)[0][0]
        if any(r["attributor_type"] in OFFICIAL for r in backed):
            out.state_basis = "official"
        elif len({r["attributor"] for r in backed}) > 1:
            out.state_basis = "multiple"
        else:
            out.state_basis = "single"
    elif rows:
        links = Counter(r["state_link"] for r in rows if r["state_link"])
        out.state_link = links.most_common(1)[0][0] if links else None
    seen = set()
    for r in rows:
        if r["attributor"] not in seen:
            seen.add(r["attributor"])
            out.attributors.append({"name": r["attributor"], "country": r["attributor_country"],
                                    "type": r["attributor_type"]})
    return out if (out.country or out.state_link) else Attribution()


class Attributor:
    """Per-resolve lookup: actor-level summaries, and attributor metadata for naming
    the party behind incident-level claims."""

    def __init__(self, conn: sqlite3.Connection):
        conn.executescript(SCHEMA)
        rows = [dict(r) for r in conn.execute("SELECT * FROM actor_attribution")]
        by_actor = defaultdict(list)
        self.known: dict[str, tuple[str | None, str | None]] = {}
        for r in rows:
            self.known.setdefault(r["attributor"].lower(), (r["attributor_country"], r["attributor_type"]))
            # A charged member's nationality, or a state actor using the group's ransomware as an
            # affiliate, says nothing about where the group itself is based or who directs it.
            if r["scope"] == "group":
                by_actor[r["actor"]].append(r)
        self.actors = {a: _summarize(rs, "actor") for a, rs in by_actor.items()}
        self.researched = {a for a, rs in by_actor.items() if any(r["origin"] == "reference" for r in rs)}

    def for_incident(self, facts, actor_names: list[str]) -> Attribution:
        """Most specific sourced claim wins: claims from the incident's own reporting, then the
        named group's researched attribution, then community-database coding (VERIS, which
        often derives a country from the group's name), then MISP's actor country."""
        claims = [f for f in facts if f["field"] == "attribution" and f["confidence"] >= 0.5]
        coded = [f for f in claims if (f["evidence"] or "").startswith("VERIS")]
        reported = [f for f in claims if f not in coded]
        if reported:
            return self._from_claims(reported)
        researched = self._from_actors([a for a in actor_names if a in self.researched])
        if researched.country or researched.state_link:
            return researched
        if coded:
            return self._from_claims(coded)
        return self._from_actors(actor_names)

    def _from_claims(self, claims) -> Attribution:
        rows = []
        for f in claims:
            name = (f["evidence"] or "").split(":", 1)[0].strip() or "unstated"
            country, kind = self.known.get(name.lower(), (None, None))
            if name.startswith("VERIS"):
                country, kind = "US", "community"
            rows.append({"country": f["value"], "state_link": f["qualifier"] or None, "attributor": name,
                         "attributor_country": country, "attributor_type": kind})
        return _summarize(rows, "incident")

    def _from_actors(self, actor_names: list[str]) -> Attribution:
        found = [self.actors[a] for a in actor_names if a in self.actors and
                 (self.actors[a].country or self.actors[a].state_link)]
        if not found:
            return Attribution()
        best = max(found, key=lambda x: (x.state_link in STATE_BACKED, bool(x.country), len(x.attributors)))
        countries = {x.country for x in found if x.country}
        if len(countries) > 1:
            best = Attribution(**{**best.__dict__, "contested": True})
        return best
