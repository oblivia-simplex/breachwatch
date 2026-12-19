"""Data for the dashboard's offline snapshot: the whole site in one HTML file.

The snapshot answers the dashboard's API calls in the browser (web/src/snapshot/engine.ts),
so it needs the data itself rather than saved responses. Two xz-compressed JSON packs are
built from the live database:

- core: the incidents and everything the charts and filters read. Loaded at start.
- details: the source records and facts behind each incident, for the detail drawer.
  Loaded in the background.

Both are cut down to what the pages show and laid out to compress well: one array per
column, no article or letter text, no raw payloads, only the fact fields the drawer lists,
repeated evidence stored once, the organization's name not repeated inside titles,
summaries and evidence, and URLs that can be rebuilt from other columns left out.
"""

import base64
import hashlib
import json
import lzma
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import date

from . import config, taxonomy

# Incident columns the snapshot keeps (org_key and updated_at are not shown or queried).
INCIDENT_COLUMNS = (
    "id", "org_name", "org_domain", "event_date", "reported_date", "country", "sector", "initial_access",
    "initial_access_confidence", "initial_access_basis", "attack_type", "cves", "exploit_timing",
    "exploit_timing_basis", "ai_involvement", "ai_autonomy", "ai_roles", "ai_tools", "threat_actors",
    "records_affected", "records_scope", "cost_usd", "cost_kind", "data_types", "sources", "source_count",
    "third_party", "third_party_basis", "campaign", "actor_country", "state_link", "state_basis",
    "attribution_basis", "attribution_contested", "attributors", "summary",
)
# Fact fields the incident drawer lists; other fields (summaries, names, dates) only feed resolution.
FACT_FIELDS = (
    "initial_access", "cve", "threat_actor", "attribution", "ai_involvement", "ai_autonomy", "ai_role",
    "ai_tool", "records_affected", "cost_usd", "country", "sector", "attack_type", "data_type",
)
METHODS = ("structured", "rule", "llm")
RANSOMWARE_LIVE_URL = "https://www.ransomware.live/id/"
LISTED_BY = " listed by "
# Evidence texts used by more records than this go in the shared table.
SHARED_EVIDENCE = 3
# Stands for the incident's organization name inside a title, summary or evidence text.
ORG = "\x01"


def _static(conn: sqlite3.Connection) -> dict[str, object]:
    """Responses that don't depend on the incident filters, as the API returns them unfiltered.
    The engine narrows the dated ones (AI operations, CVE years, ICO quarters) itself."""
    from . import api

    ops = api.ai_operations(None, None)
    dates = dict(conn.execute(
        "SELECT json_extract(payload, '$.id'), event_date FROM source_records WHERE source = 'hackingincidents_ai'"))
    for o in ops:
        o["event_date"] = dates.get(o["id"])
    op_facts = [list(r) for r in conn.execute(
        """SELECT f.source_record_id, s.event_date, f.field, f.value
           FROM facts f JOIN source_records s ON s.id = f.source_record_id
           WHERE s.source = 'hackingincidents_ai' AND f.method = 'structured'
             AND f.field IN ('ai_autonomy', 'ai_role', 'ai_tool')""")]
    # The claims table appears with the first attribution run.
    has_claims = conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'actor_attribution'").fetchone()
    claims = [dict(r) for r in conn.execute("SELECT * FROM actor_attribution ORDER BY date DESC")] if has_claims else []
    return {
        "meta": api.meta(), "coverage": api.coverage(),
        # The dashboard only lists actors that have incidents, by name and count.
        "actors": [{"canonical": a["canonical"], "incidents": a["incidents"]} for a in api._actors() if a["incidents"]],
        "supply_chain": api.supply_chain_context(), "uk": api.uk_base_rates(None, None),
        "vulns": api.vulns_summary(None, None), "ai_ops": ops, "ai_op_facts": op_facts,
        "claims": claims,
        "autonomy": list(taxonomy.AI_AUTONOMY), "third_party": list(taxonomy.THIRD_PARTY),
        "tp_sources": api.TP_SOURCES,
    }


def _fold(text: str | None, org: str | None) -> str | None:
    """`text` with the first mention of the organization replaced by a one-character mark."""
    if not text:
        return text
    text = text.replace(ORG, "")  # the mark must mean only one thing
    return text.replace(org, ORG, 1) if org and len(org) >= 4 else text


def _core(conn: sqlite3.Connection) -> tuple[dict, dict[str, int]]:
    """The core pack and each incident's position in it."""
    from .api import INCIDENT_DATE, JSON_LIST_COLUMNS, OUTLET_GROUP

    select = ", ".join(f"i.{c}" for c in INCIDENT_COLUMNS)
    # Date order keeps similar rows together, which compresses better.
    rows = conn.execute(f"SELECT {select} FROM incidents i ORDER BY {INCIDENT_DATE}, i.id").fetchall()
    cols = {c: [r[c] for r in rows] for c in INCIDENT_COLUMNS}
    for c in JSON_LIST_COLUMNS:
        cols[c] = [json.loads(v or "[]") for v in cols[c]]
    orgs = cols["org_name"]
    cols["summary"] = [_fold(s, o) for s, o in zip(cols["summary"], orgs)]
    position = {i: n for n, i in enumerate(cols["id"])}
    # An id is a hash of its anchor record's key. Where that record is a leak-site claim for
    # the same organization name, keep the group's name instead (it repeats; the hash doesn't).
    groups: dict[str, list[str]] = {}
    for r in conn.execute("SELECT incident_id, title FROM source_records WHERE source = 'ransomware_live'"):
        if r["title"] and LISTED_BY in r["title"]:
            groups.setdefault(r["incident_id"], []).append(r["title"].rsplit(LISTED_BY, 1)[1])
    cols["leak"] = [next((g for g in groups.get(i, ()) if leak_id(o, g) == i), None) for i, o in zip(cols["id"], orgs)]
    cols["id"] = [None if g else i for i, g in zip(cols["id"], cols["leak"])]
    # Which outlets carry each incident's attribution claims (see api._attribution).
    reporting = sorted(
        (position[r[0]], r[1], r[2], r[3]) for r in conn.execute(
            f"""SELECT DISTINCT s.incident_id, f.value, {OUTLET_GROUP},
                       coalesce(json_extract(s.payload, '$.outlet_country'), 'unknown')
                FROM source_records s
                JOIN facts f ON f.source_record_id = s.id AND f.field = 'attribution' AND f.confidence >= 0.5
                WHERE s.source IN ('news', 'gdelt') AND s.incident_id IS NOT NULL""")
        if r[0] in position)
    pack = {
        "version": 1,
        "cols": cols,
        "reporting": {k: [r[n] for r in reporting] for n, k in enumerate(("inc", "attributed", "outlet_group", "outlet_country"))},
        "static": _static(conn),
    }
    return pack, position


def leak_id(org: str | None, group: str) -> str:
    """The id of an incident anchored on ransomware.live's claim "org listed by group" (see resolve.py)."""
    url = _derived_url("ransomware_live", f"{org}{LISTED_BY}{group}")
    return "bw-" + hashlib.sha1(f"ransomware_live:{url}".encode()).hexdigest()[:12]


def _derived_url(source: str, title: str | None) -> str | None:
    """A record URL the engine can rebuild from the title (ransomware.live ids encode "victim@group")."""
    if source == "ransomware_live" and title and LISTED_BY in title:
        victim, group = title.rsplit(LISTED_BY, 1)
        return RANSOMWARE_LIVE_URL + base64.b64encode(f"{victim}@{group}".encode()).decode()
    return None


def _details(conn: sqlite3.Connection, position: dict[str, int], core: dict) -> dict:
    """Records and facts as parallel arrays, grouped by source so like sits next to like.

    Records of one source nearly always carry the same facts (same fields, methods and
    confidences), so each record names a "shape", a list of fact kinds, and only the
    values and evidence are stored per fact. Values go in one array per field. Evidence
    texts are stored once: the ones many records share in a small table, the rest in
    order of first use, referred to as "new" or "the one d back".
    """
    orgs = core["org_name"]
    recs = []
    for r in conn.execute(
            """SELECT incident_id, id, source, url, title, org_name, source_key, event_date, reported_date
               FROM source_records WHERE incident_id IS NOT NULL"""):
        inc = position.get(r["incident_id"])
        if inc is not None:
            recs.append((r["source"], inc, r["reported_date"] or r["event_date"] or "", r["id"], r))
    recs.sort(key=lambda t: t[:4])
    index = {t[3]: n for n, t in enumerate(recs)}

    rec = {k: [] for k in ("inc", "url", "derive", "title", "org_name", "source_key", "event_date", "reported_date", "shape")}
    runs: list[list] = []  # [source, number of records]
    previous = 0
    for source, inc, _, _, r in recs:
        if not runs or runs[-1][0] != source:
            runs.append([source, 0])
        runs[-1][1] += 1
        # Incident positions rise within a source, so the step from the last one is small.
        rec["inc"].append(inc - previous)
        previous = inc
        derive = int(bool(r["url"]) and r["url"] == _derived_url(r["source"], r["title"]))
        # The drawer shows the title, else the organization, else the key: keep only the first present.
        org = None if r["title"] else r["org_name"]
        rec["url"].append(None if derive else r["url"])
        rec["derive"].append(derive)
        rec["title"].append(_fold(r["title"], orgs[inc]))
        rec["org_name"].append(org)
        rec["source_key"].append(None if r["title"] or org else r["source_key"])
        for k in ("event_date", "reported_date"):
            # 0 stands for "the incident's own date".
            rec[k].append(0 if r[k] and r[k] == core[k][inc] else r[k])

    by_rec: list[list] = [[] for _ in recs]
    marks = ",".join("?" * len(FACT_FIELDS))
    # Same order as the detail endpoint lists a record's facts.
    for f in conn.execute(
            f"""SELECT source_record_id, field, value, qualifier, method, confidence, evidence
                FROM facts WHERE field IN ({marks}) ORDER BY field, confidence DESC""", FACT_FIELDS):
        n = index.get(f["source_record_id"])
        if n is not None:
            by_rec[n].append(f)

    used: dict[str, set[int]] = {}
    for n, fs in enumerate(by_rec):
        for f in fs:
            if f["evidence"]:
                used.setdefault(_fold(f["evidence"], orgs[recs[n][1]]), set()).add(n)
    shared = {text: k for k, text in enumerate(sorted((t for t, ns in used.items() if len(ns) > SHARED_EVIDENCE),
                                                      key=lambda t: -len(used[t])))}

    kinds: dict[tuple, int] = {}
    shapes: dict[tuple, int] = {}
    values: list[list] = [[] for _ in FACT_FIELDS]
    evidence: dict[str, int] = {}
    refs = []
    for n, fs in enumerate(by_rec):
        shape = []
        for f in fs:
            field = FACT_FIELDS.index(f["field"])
            kind = (field, METHODS.index(f["method"]), round(f["confidence"] * 1000), f["qualifier"] or None)
            shape.append(kinds.setdefault(kind, len(kinds)))
            values[field].append(f["value"])
            text = _fold(f["evidence"], orgs[recs[n][1]])
            if not text:
                refs.append(0)
            elif text in shared:
                refs.append(-1 - shared[text])
            elif text not in evidence:
                evidence[text] = len(evidence)
                refs.append(1)
            else:
                refs.append(1 + len(evidence) - evidence[text])
        rec["shape"].append(shapes.setdefault(tuple(shape), len(shapes)))
    return {
        "version": 1,
        "fields": list(FACT_FIELDS), "methods": list(METHODS),
        "runs": runs, "rec": rec,
        "kinds": [list(k) for k in kinds], "shapes": [list(s) for s in shapes],
        "values": values, "refs": refs, "ev": list(evidence), "shared": list(shared),
    }


def build(conn: sqlite3.Connection, stamp: str = "") -> dict[str, bytes]:
    """The two packs as JSON, uncompressed. Both carry `stamp`: the details pack refers to
    incidents by their position in the core pack, so the two must come from one build."""
    core, position = _core(conn)
    details = _details(conn, position, core["cols"])
    core["stamp"] = details["stamp"] = stamp
    dump = lambda pack: json.dumps(pack, separators=(",", ":"), ensure_ascii=False).encode()
    return {"core": dump(core), "details": dump(details)}


def compress(data: bytes) -> bytes:
    # CRC32 and a 32 MiB dictionary: what the small in-browser decoder (xz-embedded) accepts.
    filters = [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": 1 << 25}]
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, filters=filters)


_lock = threading.Lock()


def cached(conn: sqlite3.Connection, part: str) -> tuple[str, bytes]:
    """The build stamp and compressed pack for `part`, rebuilt only when the incidents have changed."""
    stamp = conn.execute("SELECT max(updated_at) || '-' || count(*) FROM incidents").fetchone()[0] or "empty"
    # The day is part of it: the saved "today" sets the date presets.
    stamp = "".join(c if c.isalnum() else "-" for c in f"{date.today()}-{stamp}")
    folder = config.DB_PATH.parent / "snapshot-cache"
    path = folder / f"{part}-{stamp}.json.xz"
    with _lock:
        if not path.exists():
            folder.mkdir(exist_ok=True)
            for old in folder.glob("*.json.xz"):
                old.unlink()
            packs = build(conn, stamp)
            # xz releases the interpreter lock, so the two packs compress side by side.
            with ThreadPoolExecutor(2) as pool:
                for name, data in zip(packs, pool.map(compress, packs.values())):
                    (folder / f"{name}-{stamp}.json.xz").write_bytes(data)
        return stamp, path.read_bytes()
