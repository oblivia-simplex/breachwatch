"""Read-only HTTP API over the incidents database, plus the built dashboard.

Run with: uv run uvicorn breachcomber.api:app
"""

import json
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import date
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.staticfiles import StaticFiles

from . import config, db, taxonomy
from .sources import REGISTRY

# Public deployments switch the interactive API explorer off; the JSON API stays open.
_docs = {} if not config.PUBLIC else {"docs_url": None, "redoc_url": None, "openapi_url": None}
app = FastAPI(title="Breachcomber", version="0.1.0", **_docs)

# Security headers from the app itself, so they hold even without the Caddy front door.
_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; "
        # The snapshot export fetches the font CSS and files to embed them.
        "connect-src 'self' https://fonts.googleapis.com https://fonts.gstatic.com; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"),
}


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    for k, v in _HEADERS.items():
        response.headers.setdefault(k, v)
    # Data changes only when the updater runs (every few hours): let browsers and proxies reuse it.
    if request.url.path.startswith("/api/") and response.status_code == 200:
        response.headers.setdefault("Cache-Control", "public, max-age=300")
    return response


# The aggregate endpoints scan the whole incidents table (~0.5 s each). A short cache keyed
# on the query string absorbs repeats, and a small cap on concurrent scans keeps a burst of
# requests from starving everything else.
CACHE_TTL_S = 300
CACHE_MAX = 512
_cache: OrderedDict[str, tuple[float, object]] = OrderedDict()
_cache_lock = threading.Lock()
_heavy = threading.BoundedSemaphore(4)


def _cached(key: str, compute: Callable[[], object]):
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL_S:
            _cache.move_to_end(key)
            return hit[1]
    if not _heavy.acquire(timeout=10):
        raise HTTPException(503, "busy; try again shortly")
    try:
        value = compute()
    finally:
        _heavy.release()
    with _cache_lock:
        _cache[key] = (now, value)
        while len(_cache) > CACHE_MAX:
            _cache.popitem(last=False)
    return value


DATE = Query(pattern=r"^\d{4}-\d{2}-\d{2}$")
MAX_FILTER_VALUES = 50

JSON_LIST_COLUMNS = ("cves", "threat_actors", "data_types", "sources", "ai_roles", "ai_tools", "attributors")

# The date an incident is plotted and filtered by: disclosure when known, else breach date.
INCIDENT_DATE = "coalesce(i.reported_date, i.event_date)"
# Third-party involvement counted when a source states it or a known mass campaign implies it.
THIRD_PARTY = "CASE WHEN i.third_party_basis IN ('reported', 'campaign') THEN i.third_party END"
# Sources whose records can state third-party involvement (narrative text, HHS's
# business-associate flag, VERIS coding); the share is computed over their incidents.
TP_SOURCES = sorted(name for name, cls in REGISTRY.items() if cls.narrative or cls.is_news)
TP_ELIGIBLE = (f"EXISTS (SELECT 1 FROM json_each(i.sources) s WHERE s.value IN "
               f"({','.join(repr(s) for s in TP_SOURCES)}))")

# People-ish counts only: VCDB-style raw data-record counts ("records" scope; e.g. 16B log
# rows from an exposed server) would swamp any total of people affected.
PEOPLE = "(CASE WHEN i.records_scope = 'records' THEN NULL ELSE i.records_affected END)"

LEAK_ONLY = "i.sources = '[\"ransomware_live\"]'"

# 0-days implied only by membership in a campaign whose whole wave preceded any fix are
# kept apart from those a victim's own dates (or the CVE's) establish.
TIMING_KEY = ("CASE WHEN i.exploit_timing = 'zero_day' AND i.exploit_timing_basis = 'campaign' "
              "THEN 'zero_day_campaign' ELSE coalesce(i.exploit_timing, 'unknown') END")

# Outlet ownership, folded to five groups for display.
OUTLET_GROUP = """CASE json_extract(s.payload, '$.outlet_affiliation')
    WHEN 'state' THEN 'state' WHEN 'aligned' THEN 'state'
    WHEN 'public' THEN 'public' WHEN 'independent' THEN 'independent'
    WHEN 'exile' THEN 'exile' WHEN 'foreign_funded' THEN 'exile'
    WHEN 'vendor' THEN 'vendor' WHEN 'cert' THEN 'vendor' ELSE 'unknown' END"""

REPORTED_IA = "CASE WHEN i.initial_access_basis = 'reported' THEN i.initial_access END"

SORTS = {
    "date": f"{INCIDENT_DATE}",
    "records": "i.records_affected",
    "org": "i.org_name COLLATE NOCASE",
    "cost": "i.cost_usd",
    "sources": "i.source_count",
}


@contextmanager
def reading() -> Iterator[sqlite3.Connection]:
    # Opened inside each (sync, threadpooled) endpoint: sqlite3 connections can't
    # cross threads, and FastAPI runs dependencies in a different worker thread.
    conn = db.connect_readonly(config.DB_PATH)
    try:
        yield conn
    finally:
        conn.close()


class Filters:
    """Query-string filters shared by /api/stats and /api/incidents.

    Multi-valued filters take comma-separated values. The literal value
    "unknown" matches incidents where the field is NULL (or the taxonomy's
    own "unknown"), so the UI can isolate what we don't know.
    """

    def __init__(
        self,
        from_: Annotated[str | None, Query(alias="from", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None,
        to: Annotated[str | None, DATE] = None,
        country: str | None = None,
        sector: str | None = None,
        initial_access: str | None = None,
        exploit_timing: str | None = None,
        actor: str | None = None,
        attack_type: str | None = None,
        ai: str | None = None,
        third_party: str | None = None,
        campaign: str | None = None,
        ai_autonomy: str | None = None,
        ai_role: str | None = None,
        ai_tool: str | None = None,
        origin: str | None = None,
        state: str | None = None,
        q: Annotated[str | None, Query(max_length=100)] = None,
    ):
        self.clauses: list[str] = []
        self.params: list = []
        # "?country=," and the like name no values: treat as unset, not as an empty IN ().
        (country, sector, initial_access, exploit_timing, actor, attack_type, ai, third_party, campaign,
         ai_autonomy, ai_role, ai_tool, origin, state) = (
            r if r and _split(r) else None
            for r in (country, sector, initial_access, exploit_timing, actor, attack_type, ai, third_party,
                      campaign, ai_autonomy, ai_role, ai_tool, origin, state))
        if from_:
            self.clauses.append(f"{INCIDENT_DATE} >= ?")
            self.params.append(from_)
        if to:
            self.clauses.append(f"{INCIDENT_DATE} <= ?")
            self.params.append(to)
        for column, raw in (
            ("country", country),
            ("sector", sector),
            ("initial_access", initial_access),
            ("exploit_timing", exploit_timing),
            ("attack_type", attack_type),
            ("ai_involvement", ai),
            ("ai_autonomy", ai_autonomy),
            ("actor_country", origin),
            ("state_link", state),
        ):
            if raw:
                self._in(column, raw)
        if third_party:
            values = _split(third_party)
            known = [v for v in values if v != "unknown"]
            parts = [f"{THIRD_PARTY} IN ({','.join('?' * len(known))})"] if known else []
            if "unknown" in values:
                parts.append(f"{THIRD_PARTY} IS NULL")
            self.clauses.append("(" + " OR ".join(parts) + ")")
            self.params.extend(known)
        if campaign:
            # "none" isolates incidents outside every tagged mass campaign.
            values = _split(campaign)
            named = [v for v in values if v != "none"]
            parts = [f"i.campaign IN ({','.join('?' * len(named))})"] if named else []
            if "none" in values:
                parts.append("i.campaign IS NULL")
            self.clauses.append("(" + " OR ".join(parts) + ")")
            self.params.extend(named)
        for column, raw in (("ai_roles", ai_role), ("ai_tools", ai_tool)):
            if raw:
                values = _split(raw)
                self.clauses.append(f"EXISTS (SELECT 1 FROM json_each(i.{column}) x "
                                    f"WHERE x.value COLLATE NOCASE IN ({','.join('?' * len(values))}))")
                self.params.extend(values)
        if actor:
            values = _split(actor)
            self.clauses.append(
                "EXISTS (SELECT 1 FROM json_each(i.threat_actors) a "
                f"WHERE a.value COLLATE NOCASE IN ({','.join('?' * len(values))}))"
            )
            self.params.extend(values)
        if q:
            like = f"%{q.strip()}%"
            self.clauses.append(
                "(i.org_name LIKE ? OR i.org_domain LIKE ? OR i.summary LIKE ? "
                "OR EXISTS (SELECT 1 FROM json_each(i.cves) c WHERE c.value LIKE ?))"
            )
            self.params.extend([like] * 4)

    def _in(self, column: str, raw: str) -> None:
        values = _split(raw)
        known = [v for v in values if v != "unknown"]
        parts = []
        if known:
            parts.append(f"i.{column} IN ({','.join('?' * len(known))})")
            self.params.extend(known)
        if "unknown" in values:
            parts.append(f"i.{column} IS NULL OR i.{column} = 'unknown'")
        self.clauses.append("(" + " OR ".join(parts) + ")")

    @property
    def where(self) -> str:
        return ("WHERE " + " AND ".join(self.clauses)) if self.clauses else ""


def _split(raw: str) -> list[str]:
    return [v.strip() for v in raw.split(",") if v.strip()][:MAX_FILTER_VALUES]


def _incident(row: sqlite3.Row) -> dict:
    d = dict(row)
    for col in JSON_LIST_COLUMNS:
        d[col] = json.loads(d.get(col) or "[]")
    return d


def _counts(conn, f: Filters, expr: str, limit: int | None = None) -> list[dict]:
    """Incident counts and record sums grouped by a column expression (NULL -> "unknown")."""
    sql = (
        f"SELECT coalesce({expr}, 'unknown') AS key, count(*) AS incidents, "
        f"sum({PEOPLE}) AS records FROM incidents i {f.where} "
        "GROUP BY key ORDER BY incidents DESC, key"
    )
    if limit:
        sql += f" LIMIT {int(limit)}"
    return [dict(r) for r in conn.execute(sql, f.params)]


def _group_counts(conn, where: str, params: list, expr: str) -> list[dict]:
    sql = (f"SELECT coalesce({expr}, 'unknown') AS key, count(*) AS incidents FROM incidents i {where} "
           "GROUP BY key ORDER BY incidents DESC, key")
    return [dict(r) for r in conn.execute(sql, params)]


def _json_counts(conn, where: str, params: list, column: str, limit: int = 20) -> list[dict]:
    """Counts per element of a JSON-list column (an incident counts once per element)."""
    sql = (f"SELECT x.value AS key, count(*) AS incidents FROM incidents i, json_each(i.{column}) x {where} "
           f"GROUP BY x.value ORDER BY incidents DESC, key LIMIT {int(limit)}")
    return [dict(r) for r in conn.execute(sql, params)]


def _third_party_yearly(conn, f: "Filters") -> list[dict]:
    """Per year: incidents from sources that can report third-party involvement, how many
    did, by kind, and how many of those belong to a tagged mass campaign."""
    kinds = list(taxonomy.THIRD_PARTY)
    by_kind = ", ".join(f"sum({THIRD_PARTY} = '{k}') AS {k}" for k in kinds)
    sql = f"""SELECT substr({INCIDENT_DATE}, 1, 4) AS year,
                     sum({TP_ELIGIBLE}) AS eligible,
                     sum({TP_ELIGIBLE} AND i.campaign IS NOT NULL) AS eligible_in_campaign,
                     sum({THIRD_PARTY} IS NOT NULL) AS third_party,
                     sum({THIRD_PARTY} IS NOT NULL AND i.campaign IS NOT NULL) AS in_campaign,
                     {by_kind}
              FROM incidents i {f.where} {"AND" if f.clauses else "WHERE"} {INCIDENT_DATE} IS NOT NULL
              GROUP BY year ORDER BY year"""
    return [dict(r) for r in conn.execute(sql, f.params)]


@app.get("/api/stats")
def stats(f: Annotated[Filters, Depends()]) -> dict:
    return _cached(_key("stats", f), lambda: _stats(f))


def _key(name: str, f: Filters) -> str:
    return json.dumps([name, f.clauses, f.params])


def _stats(f: Filters) -> dict:
    with reading() as conn:
        totals = dict(
            conn.execute(
                f"""SELECT count(*) AS incidents,
                       coalesce(sum({PEOPLE}), 0) AS records_affected,
                       count({PEOPLE}) AS with_records,
                       sum(i.records_scope GLOB '[A-Z][A-Z]-*') AS records_scoped,
                       sum(i.initial_access_basis = 'reported') AS with_initial_access,
                       sum(i.initial_access_basis = 'inferred') AS with_initial_access_inferred,
                       sum({THIRD_PARTY} IS NOT NULL) AS with_third_party,
                       sum({TP_ELIGIBLE}) AS third_party_eligible,
                       sum(json_array_length(i.threat_actors) > 0) AS with_actor,
                       sum(i.ai_involvement = 'confirmed') AS ai_confirmed,
                       sum(i.ai_involvement = 'suspected') AS ai_suspected,
                       coalesce(sum(i.cost_usd), 0) AS cost_usd,
                       count(i.cost_usd) AS with_cost
                   FROM incidents i {f.where}""",
                f.params,
            ).fetchone()
        )
        totals = {k: (v or 0) for k, v in totals.items()}

        actors = [
            dict(r)
            for r in conn.execute(
                f"""SELECT a.value AS key, count(*) AS incidents, sum({PEOPLE}) AS records
                    FROM incidents i, json_each(i.threat_actors) a {f.where}
                    GROUP BY a.value ORDER BY incidents DESC, key LIMIT 15""",
                f.params,
            )
        ]
        # Monthly series keyed on the same date the filters use.
        monthly = [
            dict(r)
            for r in conn.execute(
                f"""SELECT substr({INCIDENT_DATE}, 1, 7) AS month, count(*) AS incidents,
                       coalesce(sum({PEOPLE}), 0) AS records,
                       sum({LEAK_ONLY}) AS leak_only
                    FROM incidents i {f.where}
                    {"AND" if f.clauses else "WHERE"} {INCIDENT_DATE} IS NOT NULL
                    GROUP BY month ORDER BY month""",
                f.params,
            )
        ]
        and_ = "AND" if f.clauses else "WHERE"
        autonomy_cols = ", ".join(f"coalesce(sum(i.ai_autonomy = '{k}'), 0) AS ai_{k}" for k in taxonomy.AI_AUTONOMY)
        # Per day, so the timeline can bin by day, week or month as it zooms.
        daily = [
            dict(r)
            for r in conn.execute(
                f"""SELECT {INCIDENT_DATE} AS day, count(*) AS incidents,
                       coalesce(sum({PEOPLE}), 0) AS records,
                       sum({LEAK_ONLY}) AS leak_only,
                       sum(i.ai_involvement != 'none_reported') AS ai, {autonomy_cols}
                    FROM incidents i {f.where} {and_} {INCIDENT_DATE} IS NOT NULL
                    GROUP BY day ORDER BY day""",
                f.params,
            )
        ]
        ai_where = f"{f.where} {and_} i.ai_involvement != 'none_reported'"
        vuln_where = f.where + (" AND " if f.clauses else "WHERE ") + "i.initial_access = 'vuln_exploit' AND i.initial_access_basis = 'reported'"
        return {
            "totals": totals,
            # Reported causes only; proxy-based guesses are listed separately.
            "initial_access": _counts(conn, f, REPORTED_IA),
            "third_party": [b for b in _counts(conn, f, THIRD_PARTY) if b["key"] != "unknown"],
            "third_party_yearly": _third_party_yearly(conn, f),
            "initial_access_inferred": [
                b for b in _counts(conn, f, "CASE WHEN i.initial_access_basis = 'inferred' THEN i.initial_access END")
                if b["key"] != "unknown"
            ],
            "exploit_timing_cves": [
                dict(r)
                for r in conn.execute(
                    f"""SELECT {TIMING_KEY} AS key, count(DISTINCT c.value) AS cves
                        FROM incidents i, json_each(i.cves) c {vuln_where} GROUP BY 1""",
                    f.params,
                )
            ],
            "exploit_timing": [
                dict(r)
                for r in conn.execute(
                    f"""SELECT {TIMING_KEY} AS key, count(*) AS incidents,
                           sum({PEOPLE}) AS records
                        FROM incidents i {vuln_where} GROUP BY key ORDER BY incidents DESC""",
                    f.params,
                )
            ],
            "attack_type": _counts(conn, f, "i.attack_type"),
            "ai_involvement": _counts(conn, f, "i.ai_involvement"),
            "sector": _counts(conn, f, "i.sector"),
            "country": _counts(conn, f, "i.country"),
            "threat_actors": actors,
            "monthly": monthly,
            "daily": daily,
            "ai_autonomy": _group_counts(conn, ai_where, f.params, "i.ai_autonomy"),
            "ai_roles": _json_counts(conn, ai_where, f.params, "ai_roles"),
            "ai_tools": _json_counts(conn, ai_where, f.params, "ai_tools"),
            "cost_kinds": [dict(r) for r in conn.execute(
                f"""SELECT i.cost_kind AS key, count(*) AS incidents, sum(i.cost_usd) AS usd
                    FROM incidents i {f.where} {and_} i.cost_usd IS NOT NULL
                    GROUP BY 1 ORDER BY usd DESC""", f.params)],
            "state_link": _counts(conn, f, "i.state_link"),
            "origin": _counts(conn, f, "i.actor_country"),
        }


@app.get("/api/attribution")
def attribution(f: Annotated[Filters, Depends()]) -> dict:
    """Attacker origin vs victim country, and who made the attributions."""
    return _cached(_key("attribution", f), lambda: _attribution(f))


def _attribution(f: Filters) -> dict:
    with reading() as conn:
        and_ = "AND" if f.clauses else "WHERE"
        attributed = f"{f.where} {and_} i.actor_country IS NOT NULL"
        flows = [dict(r) for r in conn.execute(
            f"""SELECT i.actor_country AS origin, i.country AS victim, count(*) AS incidents,
                       sum(i.state_link IN ('state_sponsored', 'state_affiliated')) AS state_backed
                FROM incidents i {attributed} AND i.country IS NOT NULL
                GROUP BY origin, victim ORDER BY incidents DESC""", f.params)]
        origins = [dict(r) for r in conn.execute(
            f"""SELECT i.actor_country AS key, count(*) AS incidents,
                       sum(i.state_link IN ('state_sponsored', 'state_affiliated')) AS state_backed,
                       sum(i.attribution_contested) AS contested
                FROM incidents i {attributed} GROUP BY key ORDER BY incidents DESC""", f.params)]
        basis = _group_counts(conn, attributed, f.params, "i.attribution_basis")
        state_basis = _group_counts(conn, f"{f.where} {and_} i.state_link IN ('state_sponsored', 'state_affiliated')",
                                    f.params, "i.state_basis")
        # Who stands behind the attributions: an incident counts once per attributor.
        attributors = [dict(r) for r in conn.execute(
            f"""SELECT json_extract(a.value, '$.name') AS name, json_extract(a.value, '$.country') AS country,
                       json_extract(a.value, '$.type') AS type, count(*) AS incidents
                FROM incidents i, json_each(i.attributors) a {attributed}
                GROUP BY name ORDER BY incidents DESC LIMIT 40""", f.params)]
        by_attributor_country = [dict(r) for r in conn.execute(
            # GROUP BY position: json_each has its own "key" column, which a "key" alias would lose to.
            f"""SELECT coalesce(json_extract(a.value, '$.country'), 'unknown') AS key, count(*) AS incidents
                FROM incidents i, json_each(i.attributors) a {attributed}
                GROUP BY 1 ORDER BY incidents DESC""", f.params)]
        # Which outlets carry incident-level attribution claims: per attributed country, the
        # reporting outlets' ownership group and base country (an incident counts once per pair).
        reporting = [dict(r) for r in conn.execute(
            f"""SELECT f.value AS attributed, {OUTLET_GROUP} AS outlet_group,
                       coalesce(json_extract(s.payload, '$.outlet_country'), 'unknown') AS outlet_country,
                       count(DISTINCT i.id) AS incidents
                FROM incidents i
                JOIN source_records s ON s.incident_id = i.id
                JOIN facts f ON f.source_record_id = s.id AND f.field = 'attribution' AND f.confidence >= 0.5
                {f.where} {and_} s.source IN ('news', 'gdelt')
                GROUP BY 1, 2, 3 ORDER BY incidents DESC""", f.params)]
        totals = dict(conn.execute(
            f"""SELECT count(*) AS incidents, count(i.actor_country) AS attributed,
                       sum(i.attribution_contested) AS contested,
                       sum(i.state_link IN ('state_sponsored', 'state_affiliated')) AS state_backed
                FROM incidents i {f.where}""", f.params).fetchone())
        return {"totals": {k: v or 0 for k, v in totals.items()}, "flows": flows, "origins": origins,
                "basis": basis, "state_basis": state_basis, "attributors": attributors, "reporting": reporting,
                "attributor_countries": by_attributor_country}


@app.get("/api/attribution/actors")
def attribution_actors(actor: str) -> list[dict]:
    """Every attribution claim on file for one actor, with its source."""
    with reading() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM actor_attribution WHERE actor = ? COLLATE NOCASE ORDER BY date DESC", (actor,))]


@app.get("/api/incidents")
def incidents(
    f: Annotated[Filters, Depends()],
    sort: str = "date",
    order: str = "desc",
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
) -> dict:
    with reading() as conn:
        if sort not in SORTS:
            raise HTTPException(400, f"sort must be one of {sorted(SORTS)}")
        direction = "ASC" if order.lower() == "asc" else "DESC"
        total = conn.execute(f"SELECT count(*) FROM incidents i {f.where}", f.params).fetchone()[0]
        rows = conn.execute(
            f"""SELECT i.* FROM incidents i {f.where}
                ORDER BY {SORTS[sort]} IS NULL, {SORTS[sort]} {direction}, i.id
                LIMIT ? OFFSET ?""",
            [*f.params, limit, offset],
        )
        return {"total": total, "limit": limit, "offset": offset, "items": [_incident(r) for r in rows]}


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: str) -> dict:
    with reading() as conn:
        row = conn.execute("SELECT * FROM incidents i WHERE i.id = ?", (incident_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "incident not found")
        records = [
            dict(r)
            for r in conn.execute(
                """SELECT id, source, source_key, url, org_name, org_domain, event_date, reported_date,
                       title, first_seen, last_seen
                   FROM source_records WHERE incident_id = ? ORDER BY coalesce(reported_date, event_date)""",
                (incident_id,),
            )
        ]
        facts_by_record: dict[int, list[dict]] = {r["id"]: [] for r in records}
        if records:
            ids = list(facts_by_record)
            for fr in conn.execute(
                f"""SELECT source_record_id, field, value, qualifier, method, confidence, evidence
                    FROM facts WHERE source_record_id IN ({','.join('?' * len(ids))})
                    ORDER BY field, confidence DESC""",
                ids,
            ):
                d = dict(fr)
                facts_by_record[d.pop("source_record_id")].append(d)
        for r in records:
            r["facts"] = facts_by_record[r["id"]]
        return {"incident": _incident(row), "source_records": records}


@app.get("/api/actors")
def actors() -> list[dict]:
    return _cached("actors", _actors)


def _actors() -> list[dict]:
    with reading() as conn:
        counts = {
            r["actor"]: r["n"]
            for r in conn.execute(
                "SELECT a.value AS actor, count(*) AS n FROM incidents i, json_each(i.threat_actors) a GROUP BY a.value"
            )
        }
        out = []
        for r in conn.execute("SELECT * FROM actors ORDER BY canonical"):
            d = dict(r)
            d["aliases"] = json.loads(d["aliases"] or "[]")
            d["sources"] = json.loads(d["sources"] or "[]")
            d["incidents"] = counts.pop(d["canonical"], 0)
            out.append(d)
        # Actors named on incidents but absent from the actor catalogue still get listed.
        out.extend({"canonical": name, "kind": None, "country": None, "aliases": [], "description": None,
                    "sources": [], "incidents": n} for name, n in counts.items())
        return sorted(out, key=lambda d: (-d["incidents"], d["canonical"].lower()))


@app.get("/api/meta")
def meta() -> dict:
    with reading() as conn:
        runs = [
            dict(r)
            for r in conn.execute(
                """SELECT task,
                       max(CASE WHEN status IN ('ok', 'success') THEN finished_at END) AS last_success,
                       max(started_at) AS last_attempt,
                       (SELECT r2.status FROM runs r2 WHERE r2.task = r.task ORDER BY r2.started_at DESC LIMIT 1)
                           AS last_status
                   FROM runs r GROUP BY task ORDER BY task"""
            )
        ]
        sources = [
            dict(r)
            for r in conn.execute(
                "SELECT source, count(*) AS records, max(last_seen) AS last_seen FROM source_records GROUP BY source"
            )
        ]
        last_update = conn.execute("SELECT max(updated_at) FROM incidents").fetchone()[0]
        return {
            "taxonomy": {
                "initial_access": taxonomy.INITIAL_ACCESS,
                "attack_type": taxonomy.ATTACK_TYPE,
                "ai_involvement": taxonomy.AI_INVOLVEMENT,
                "exploit_timing": taxonomy.EXPLOIT_TIMING,
                "third_party": taxonomy.THIRD_PARTY,
                "ai_autonomy": taxonomy.AI_AUTONOMY,
                "ai_role": taxonomy.AI_ROLE,
                "state_link": taxonomy.STATE_LINK,
                "sectors": list(taxonomy.SECTORS),
            },
            "runs": runs,
            "sources": sources,
            "last_update": last_update,
            # Whether the whole-site snapshot can be exported from this server.
            "snapshot": not config.PUBLIC,
            "start_date": config.START_DATE,
            "today": date.today().isoformat(),
        }


@app.get("/api/coverage")
def coverage() -> list[dict]:
    """Source records per source and year, so readers can see how coverage shifts over time."""
    with reading() as conn:
        return [
            dict(r)
            for r in conn.execute(
                """SELECT source, substr(coalesce(event_date, reported_date), 1, 4) AS year, count(*) AS records
                   FROM source_records
                   WHERE coalesce(event_date, reported_date) >= '2020'
                   GROUP BY source, year ORDER BY source, year"""
            )
        ]


@app.get("/api/ai-operations")
def ai_operations(date_from: Annotated[str | None, Query(alias="from", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None,
                  date_to: Annotated[str | None, Query(alias="to", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None) -> list[dict]:
    """The hackingincidents.ai ledger: campaign-level AI-involved operations, newest first."""
    with reading() as conn:
        rows = conn.execute(
            """SELECT s.payload, s.incident_id, s.event_date, s.url,
                      (SELECT i.source_count FROM incidents i WHERE i.id = s.incident_id) AS incident_sources
               FROM source_records s
               WHERE s.source = 'hackingincidents_ai'
                 AND (? IS NULL OR s.event_date >= ?) AND (? IS NULL OR s.event_date <= ?)
               ORDER BY s.event_date DESC, s.id DESC""",
            (date_from, date_from, date_to, date_to),
        ).fetchall()
    out = []
    for r in rows:
        p = json.loads(r["payload"])
        out.append({
            "id": p["id"], "date": p["date"], "title": p["title"], "actor": p["actor"],
            "actor_type": p["actor_type"], "targets": p["targets"], "ai_role": p["ai_role"],
            "autonomy": p["autonomy"], "confidence": p["confidence"], "url": r["url"],
            # Link only when the entry joined an incident that other sources also report.
            "incident_id": r["incident_id"] if (r["incident_sources"] or 0) > 1 else None,
        })
    return out


@app.get("/api/ai-operations/summary")
def ai_operations_summary(date_from: Annotated[str | None, Query(alias="from", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None,
                          date_to: Annotated[str | None, Query(alias="to", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None) -> dict:
    """How AI was used across the hackingincidents.ai ledger's operations (campaign-level,
    so counted separately from incidents): autonomy, roles and named tools, from the
    ledger's own coding."""
    from .resolve import tool_key, tool_names

    with reading() as conn:
        rows = conn.execute(
            """SELECT f.source_record_id, f.field, f.value, f.method, f.confidence
               FROM facts f JOIN source_records s ON s.id = f.source_record_id
               WHERE s.source = 'hackingincidents_ai' AND f.method = 'structured'
                 AND f.field IN ('ai_autonomy', 'ai_role', 'ai_tool')
                 AND (? IS NULL OR s.event_date >= ?) AND (? IS NULL OR s.event_date <= ?)""",
            (date_from, date_from, date_to, date_to),
        ).fetchall()
        total = conn.execute(
            """SELECT count(*) FROM source_records WHERE source = 'hackingincidents_ai'
                 AND (? IS NULL OR event_date >= ?) AND (? IS NULL OR event_date <= ?)""",
            (date_from, date_from, date_to, date_to)).fetchone()[0]
    by_rec: dict[int, list] = {}
    for r in rows:
        by_rec.setdefault(r["source_record_id"], []).append(r)
    names = tool_names(by_rec)
    counts = {"ai_autonomy": {}, "ai_role": {}, "ai_tool": {}}
    for facts in by_rec.values():
        seen = set()
        for f in facts:
            v = names.get(tool_key(f["value"]) or "") if f["field"] == "ai_tool" else f["value"]
            if v and (f["field"], v) not in seen:
                seen.add((f["field"], v))
                counts[f["field"]][v] = counts[f["field"]].get(v, 0) + 1
    ranked = lambda d: [{"key": k, "operations": n} for k, n in sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))]
    with_autonomy = sum(counts["ai_autonomy"].values())
    return {"operations": total, "ai_autonomy": ranked(counts["ai_autonomy"]) +
            ([{"key": "unspecified", "operations": total - with_autonomy}] if total > with_autonomy else []),
            "ai_roles": ranked(counts["ai_role"]), "ai_tools": ranked(counts["ai_tool"])[:20]}


@app.get("/api/vulns/summary")
def vulns_summary(date_from: Annotated[str | None, Query(alias="from", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None,
                  date_to: Annotated[str | None, Query(alias="to", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None) -> dict:
    """CVE-level zero-day vs n-day by year (KEV catalogs + Project Zero), not tied to the breaches."""
    from . import vulns

    with reading() as conn:
        return vulns.summary(conn, int(date_from[:4]) if date_from else None, int(date_to[:4]) if date_to else None)


@app.get("/api/vulns")
def vulns_list(timing: Literal["zero_day", "n_day", "unknown"] | None = None,
               limit: Annotated[int, Query(ge=1, le=500)] = 50) -> list[dict]:
    from . import vulns

    with reading() as conn:
        return vulns.recent(conn, timing, limit)



@app.get("/api/supply-chain/context")
def supply_chain_context() -> dict:
    """Corroborating series for third-party / supply-chain trends (see supplychain.py),
    plus the tagged campaigns and their incident counts."""
    from .supplychain import CAMPAIGNS

    with reading() as conn:
        rows = conn.execute("SELECT * FROM context_series ORDER BY series, breakdown, period").fetchall()
        campaign_counts = dict(conn.execute(
            "SELECT campaign, count(*) FROM incidents WHERE campaign IS NOT NULL GROUP BY campaign").fetchall())
    series: dict[str, dict] = {}
    for r in rows:
        s = series.setdefault(r["series"], {"series": r["series"], "unit": r["unit"], "source": r["source"],
                                            "url": r["url"], "rows": []})
        s["rows"].append({"period": r["period"], "value": r["value"], "breakdown": r["breakdown"], "note": r["note"]})
    return {
        "series": list(series.values()),
        "campaigns": [{"name": c.name, "kind": c.kind, "start": c.start, "end": c.end,
                       "incidents": campaign_counts.get(c.name, 0)} for c in CAMPAIGNS],
    }


def _quarter(d: str) -> str:
    return f"{d[:4]}-Q{(int(d[5:7]) - 1) // 3 + 1}"


@app.get("/api/uk-base-rates")
def uk_base_rates(date_from: Annotated[str | None, Query(alias="from", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None,
                  date_to: Annotated[str | None, Query(alias="to", pattern=r"^\d{4}-\d{2}-\d{2}$")] = None) -> dict:
    """ICO breach reports per quarter by cyber incident type (see ukcontext.py)."""
    from .ukcontext import CATEGORIES, PAGE, SOURCE

    lo = _quarter(date_from) if date_from else "0000-Q0"
    hi = _quarter(date_to) if date_to else "9999-Q9"
    with reading() as conn:
        rows = conn.execute(
            """SELECT series, period, breakdown, value FROM context_series
               WHERE series IN ('ico_cyber_reports', 'ico_reports') AND period BETWEEN ? AND ?""",
            (lo, hi),
        ).fetchall()
    quarters: dict[str, dict] = {}
    for r in rows:
        q = quarters.setdefault(r["period"], {"quarter": r["period"], "all": 0, "cyber": 0, **dict.fromkeys(CATEGORIES, 0)})
        q[r["breakdown"]] = int(r["value"])
    return {"categories": list(CATEGORIES), "quarters": sorted(quarters.values(), key=lambda q: q["quarter"]),
            "source": SOURCE, "url": PAGE}


@app.get("/api/snapshot/{part}")
def snapshot_part(part: Literal["core", "details"]) -> Response:
    """The data packs the dashboard's "Export snapshot" builds its offline copy from
    (see offline.py). They hold every incident, so a public deployment doesn't serve them."""
    if config.PUBLIC:
        raise HTTPException(404, "snapshots are off on public deployments")
    from . import offline

    with reading() as conn:
        stamp, data = offline.cached(conn, part)
    # The two packs only work as a pair from one build: the stamp lets the page check, and
    # nothing may hand back an older copy of one of them.
    return Response(data, media_type="application/octet-stream",
                    headers={"X-Snapshot-Stamp": stamp, "Cache-Control": "no-store"})


_dist = config.ROOT / "web" / "dist"
if _dist.is_dir():
    app.mount("/", StaticFiles(directory=_dist, html=True), name="web")

