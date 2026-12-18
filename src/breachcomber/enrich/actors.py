"""Threat actor dictionary: canonical names and aliases.

Built from ransomware.live's group list and MISP galaxies (threat-actor,
ransomware). Used to canonicalize actor names from structured sources and to
spot actor mentions in free text.
"""

import json
import re
import sqlite3
from collections import defaultdict
from functools import cache

from .. import http
from ..config import CACHE_DIR

MISP = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/{}.json"
RANSOMWARE_LIVE_GROUPS = "https://api.ransomware.live/v2/groups"

# Merges the alias graph can't infer (leak-site slugs that differ from the brand).
_MANUAL_ALIASES = {
    "LockBit": ["lockbit2", "lockbit3", "lockbit5", "LockBit 3.0", "LockBitSupp"],
    "ALPHV": ["alphv", "BlackCat", "Noberus"],
    "Cl0p": ["clop", "Cl0p", "TA505", "FIN11", "Lace Tempest"],
    "Scattered Spider": ["UNC3944", "Octo Tempest", "0ktapus", "Muddled Libra", "Scatter Swine"],
    "ShinyHunters": ["shinyhunters", "UNC6040"],
    "Black Basta": ["blackbasta"],
    "Hunters International": ["hunters", "World Leaks", "worldleaks"],
    "RansomHub": ["ransomhub"],
    "Lapsus$": ["lapsus", "DEV-0537", "Strawberry Tempest"],
    "Predatory Sparrow": ["Gonjeshke Darande", "Gonjeshke Darande (Predatory Sparrow)", "گنجشک درنده"],
}

# Generic words that are also group names; matched in text only with context.
_CONTEXT_WORDS = r"(?i:ransomware|gang|group|hackers?|threat actors?|operators?|crew|affiliates?|extortion|APT)"


def alias_key(name: str) -> str:
    s = re.sub(r"[^a-z0-9$]", "", name.lower())
    # Strip trailing generic words repeatedly ("Cl0p ransomware group" -> "cl0p").
    while (t := re.sub(r"(ransomware|ransom|leaks?|team|group|gang|hackers?|actors?|threat)$", "", s)) != s and t:
        s = t
    return s


def _load_json(url: str, name: str):
    path = CACHE_DIR / "actors" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = http.get(url, min_interval=2).json()
        path.write_text(json.dumps(data))
        return data
    except Exception:
        if path.exists():
            return json.loads(path.read_text())
        raise


def refresh(conn: sqlite3.Connection) -> int:
    """Rebuild the actors tables from upstream dictionaries. Returns actor count."""
    # Union-find over alias keys so any shared alias merges two entries.
    parent: dict[str, str] = {}

    def find(k):
        while parent.setdefault(k, k) != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    entries = []  # (display, aliases, kind, country, description, source)

    for g in _load_json(RANSOMWARE_LIVE_GROUPS, "ransomware_live_groups.json"):
        alt = g.get("altname")
        aliases = [g["name"]] + ([a.strip() for a in alt.split(",")] if alt and alt != "None" else [])
        entries.append((g["name"], aliases, "ransomware", None, g.get("description"), "ransomware.live"))
    for galaxy, kind in (("threat-actor", None), ("ransomware", "ransomware")):
        for v in _load_json(MISP.format(galaxy), f"misp_{galaxy}.json")["values"]:
            meta = v.get("meta", {})
            aliases = [v["value"], *meta.get("synonyms", [])]
            k = kind or ("apt" if meta.get("cfr-suspected-state-sponsor") or meta.get("country") else "crime")
            entries.append((v["value"], aliases, k, meta.get("country"), v.get("description"), f"misp:{galaxy}"))
    for display, aliases in _MANUAL_ALIASES.items():
        entries.append((display, [display, *aliases], None, None, None, "manual"))

    for _, aliases, *_ in entries:
        keys = [alias_key(a) for a in aliases if len(alias_key(a)) >= 3]
        for k in keys[1:]:
            parent[find(k)] = find(keys[0])

    groups: dict[str, dict] = defaultdict(lambda: {"names": [], "aliases": set(), "kind": None, "country": None,
                                                   "description": None, "sources": set()})
    for display, aliases, kind, country, desc, src in entries:
        keys = [alias_key(a) for a in aliases if len(alias_key(a)) >= 3]
        if not keys:
            continue
        g = groups[find(keys[0])]
        g["names"].append((src, display))
        g["aliases"].update(a for a in aliases if a)
        g["kind"] = g["kind"] or kind
        g["country"] = g["country"] or country
        if desc and (src.startswith("misp") or not g["description"]):
            g["description"] = desc
        g["sources"].add(src)

    conn.execute("DELETE FROM actor_aliases")
    conn.execute("DELETE FROM actors")
    for g in groups.values():
        # Prefer a hand-picked name; for leak-site groups, the group's own brand (as
        # ransomware.live names it) over vendor tracking names like "Storm-1567";
        # otherwise MISP's name. Use the best-cased spelling among aliases of that name.
        rank = {"manual": 0, "ransomware.live": 1, "misp:ransomware": 2, "misp:threat-actor": 3}
        chosen = sorted(g["names"], key=lambda n: rank[n[0]])[0][1]
        canonical = chosen
        if chosen == chosen.lower():  # a bare slug; ALL-CAPS names (ALPHV, PLAY) are deliberate
            spellings = [a for a in g["aliases"] if alias_key(a) == alias_key(chosen)]
            canonical = max(spellings, key=lambda a: (a not in (a.lower(), a.upper()), a != a.lower(), -len(a)))
            if canonical == canonical.lower():
                canonical = canonical.title()  # bare leak-site slug: "safepay" -> "Safepay"
        canonical = re.sub(r"\s+ransomware$", "", canonical, flags=re.I)
        conn.execute(
            "INSERT OR REPLACE INTO actors (canonical, kind, country, aliases, description, sources) VALUES (?,?,?,?,?,?)",
            (canonical, g["kind"], g["country"], json.dumps(sorted(g["aliases"])), g["description"],
             json.dumps(sorted(g["sources"]))),
        )
        for a in g["aliases"]:
            if len(k := alias_key(a)) >= 3:
                conn.execute("INSERT OR REPLACE INTO actor_aliases (alias_key, canonical) VALUES (?, ?)", (k, canonical))
    conn.commit()
    canonicalizer.cache_clear()
    matcher.cache_clear()
    return len(groups)


@cache
def canonicalizer(db_path: str):
    from ..db import connect
    from pathlib import Path

    conn = connect(Path(db_path))
    table = dict(conn.execute("SELECT alias_key, canonical FROM actor_aliases").fetchall())
    conn.close()
    return table


def canonicalize(name: str, db_path) -> str:
    """Canonical actor name, or the input (trimmed) if unknown."""
    return canonicalizer(str(db_path)).get(alias_key(name), name.strip())


@cache
def matcher(db_path: str) -> list[tuple[str, re.Pattern, str]]:
    from pathlib import Path

    from ..db import connect

    conn = connect(Path(db_path))
    rows = conn.execute("SELECT canonical, aliases FROM actors").fetchall()
    conn.close()

    patterns = []
    for row in rows:
        for a in {a.strip() for a in json.loads(row["aliases"])}:
            if len(a) < 3:
                continue
            esc = re.escape(a)
            if re.search(r"\d", a) and re.search(r"[A-Za-z]", a):
                # APT29, UNC3944, FIN7, TA505: distinctive enough on their own.
                pat = re.compile(rf"\b{esc}\b", re.I)
            elif " " in a and len(a) >= 8:
                # Multi-word names (Volt Typhoon, Scattered Spider): case-sensitive.
                pat = re.compile(rf"\b{esc}\b")
            elif a[:1].isupper() and len(a) >= 4:
                # Single words (Akira, Play, Medusa) need a context word just before or after.
                pat = re.compile(rf"\b{esc}\W+(?:\w+\W+){{0,2}}{_CONTEXT_WORDS}\b|"
                                 rf"\b{_CONTEXT_WORDS}\W+(?:group\W+|gang\W+)?{esc}\b")
            else:
                continue
            patterns.append((a.lower(), pat, row["canonical"]))
    return patterns


def find_mentions(text: str, db_path) -> list[tuple[str, str]]:
    """[(canonical, evidence snippet)] for actors mentioned in `text`."""
    found = {}
    lowered = text.lower()
    for needle, pat, canonical in matcher(str(db_path)):
        # Substring test first: thousands of aliases, almost all absent.
        if canonical in found or needle not in lowered:
            continue
        if m := pat.search(text):
            found[canonical] = text[max(0, m.start() - 80): m.end() + 80].replace("\n", " ")
    return list(found.items())
