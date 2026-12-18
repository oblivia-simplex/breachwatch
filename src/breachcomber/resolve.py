"""Entity resolution and fact reconciliation: source_records -> incidents.

Clustering: records from structured sources are linked when they share an
organization key (normalized name) or registered domain and their dates fall
within WINDOW of each other (single-linkage, so a disclosure months after a
leak-site post still joins). News records are attached afterwards by matching
victim names (LLM-extracted, or found in the headline) to existing clusters.

Reconciliation: categorical fields combine facts with noisy-OR per value
(independent weak signals reinforce each other); numeric fields prefer the
widest-scope, most trustworthy figure. The incidents table is rebuilt in full
each run; incident ids derive from each cluster's earliest record, so they
stay stable as more sources join.
"""

import hashlib
import json
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import date
from functools import cache
from pathlib import Path

from .db import now
from .enrich.cve import exploit_timing, latest_possible
from .enrich.windows import classify, windows_for
from rapidfuzz import fuzz

from .config import DB_PATH
from .enrich.actors import canonicalize
from .normalize import domain_of, org_key
from .sources.base import REGISTRY
from .attribution import Attributor, load as load_attribution
from .supplychain import tag_campaign
from .taxonomy import INITIAL_ACCESS_SPECIFICITY

WINDOW_DAYS = 270
NEWS_WINDOW_DAYS = 180
# Sources whose event_date is when the item was posted or published, not when the breach happened.
UNDATED_EVENT_SOURCES = {"ransomware_live", "news", "gdelt"}
# Which source's spelling of the organization name to display, best first.
NAME_PRIORITY = ["sec_8k", "hhs_ocr", "wa_ag", "ca_ag", "vcdb", "hibp", "ransomware_live"]
METHOD_WEIGHT = {"structured": 1.0, "llm": 1.0, "rule": 0.8}
MIN_SCORE = {"initial_access": 0.35, "attack_type": 0.35, "country": 0.3, "sector": 0.35,
             "threat_actor": 0.5, "data_type": 0.5, "third_party": 0.45}
# Records scopes, widest first; state-AG counts ("US-XX") rank last.
# "records" counts data records (rows), not people, e.g. VCDB's data_total.
SCOPE_RANK = {"global": 0, "accounts": 1, "records": 2}
COST_RANK = {"reported": 0, "fine": 1, "settlement": 2, "ransom_paid": 3, "ransom_demand": 4}
# Court records arrive long after the breach: match an incident up to this long before the filing.
LAGGED_WINDOW_DAYS = 3 * 365


class UnionFind:
    def __init__(self, n):
        self.parent = list(range(n))

    def find(self, i):
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a, b):
        self.parent[self.find(a)] = self.find(b)


def _day(d: str | None) -> int | None:
    return date.fromisoformat(d).toordinal() if d else None


def _rec_day(r) -> int:
    return _day(r["event_date"]) or _day(r["reported_date"]) or _day(r["first_seen"][:10])


def _names_compatible(a, b) -> bool:
    ka, kb = org_key(a["org_name"] or ""), org_key(b["org_name"] or "")
    if not ka or not kb or domain_of(a["org_name"]) or domain_of(b["org_name"]):
        return True  # one side is just the domain itself
    return fuzz.token_set_ratio(ka, kb) >= 70


def cluster(records: list[sqlite3.Row]) -> list[list[int]]:
    uf = UnionFind(len(records))
    blocks: dict[tuple, list[int]] = defaultdict(list)
    for i, r in enumerate(records):
        if (k := org_key(r["org_name"] or "")) and len(k) >= 3:
            blocks[("name", k)].append(i)
        if r["org_domain"]:
            blocks[("domain", r["org_domain"])].append(i)
    for (kind, _), members in blocks.items():
        members.sort(key=lambda i: _rec_day(records[i]))
        for a, b in zip(members, members[1:]):
            if _rec_day(records[b]) - _rec_day(records[a]) > WINDOW_DAYS:
                continue
            # A shared registered domain alone isn't enough: many organizations sit
            # under one (fairfield.nsw.gov.au, rfs.nsw.gov.au -> nsw.gov.au).
            if kind == "domain" and not _names_compatible(records[a], records[b]):
                continue
            uf.union(a, b)
    groups = defaultdict(list)
    for i in range(len(records)):
        groups[uf.find(i)].append(i)
    return list(groups.values())


def _noisy_or(facts) -> dict[str, float]:
    miss = defaultdict(lambda: 1.0)
    for f in facts:
        miss[f["value"]] *= 1 - min(0.99, f["confidence"] * METHOD_WEIGHT[f["method"]])
    return {v: 1 - m for v, m in miss.items()}


def _pick(facts, field):
    scores = {v: s for v, s in _noisy_or(f for f in facts if f["field"] == field).items()
              if s >= MIN_SCORE.get(field, 0.35) and v != "unknown"}
    if not scores:
        return None, None
    if field == "initial_access":
        best = max(scores, key=lambda v: (scores[v] >= 0.5, INITIAL_ACCESS_SPECIFICITY.get(v, 0), scores[v]))
    else:
        best = max(scores, key=scores.get)
    return best, round(scores[best], 3)


def _records_affected(facts):
    cands = [f for f in facts if f["field"] == "records_affected" and f["confidence"] >= 0.35]
    # Where a record states its count in a structured field, an LLM reading of the same
    # record's text only re-reads that number with a guessed scope (e.g. VCDB's
    # data-record totals relabelled "global"), so the structured fact stands alone.
    has_structured = {f["source_record_id"] for f in cands if f["method"] == "structured"}
    cands = [f for f in cands if not (f["method"] == "llm" and f["source_record_id"] in has_structured)]
    if not cands:
        return None, None
    trusted = [f for f in cands if f["method"] != "rule"] or cands
    best = min(trusted, key=lambda f: (SCOPE_RANK.get(f["qualifier"], 9), -int(f["value"])))
    return int(best["value"]), best["qualifier"] or "global"


def _cost(facts):
    cands = [f for f in facts if f["field"] == "cost_usd" and f["confidence"] >= 0.35]
    if not cands:
        return None, None
    trusted = [f for f in cands if f["method"] != "rule"] or cands
    best = min(trusted, key=lambda f: (COST_RANK.get(f["qualifier"], 9), -float(f["value"])))
    return float(best["value"]), best["qualifier"] or "reported"


def _ai(facts):
    ai = [f for f in facts if f["field"] == "ai_involvement"]
    if any(f["value"] == "confirmed" and f["confidence"] >= 0.6 for f in ai):
        return "confirmed"
    scores = _noisy_or(f for f in ai if f["value"] in ("confirmed", "suspected"))
    return "suspected" if sum(scores.values()) >= 0.5 else "none_reported"


_TOOL_SUFFIX = re.compile(r"\s+(?:cli|agents?|sub-agents|assistant)$", re.I)


def tool_key(name: str) -> str | None:
    """Grouping key for an AI tool name ("Cairn agents", "Claude Code CLI" -> "cairn", "claude code"),
    or None for descriptions rather than names ("other AI models for vetting findings")."""
    n = re.sub(r"^openai\s+", "", name.strip(), flags=re.I)
    while (m := _TOOL_SUFFIX.sub("", n)) != n:
        n = m
    if len(n) < 2 or len(n.split()) > 4 or n[0].islower() and " " in n:
        return None
    return n.lower()


def tool_names(facts_by_rec) -> dict[str, str]:
    """Display spelling per tool key: the ledger's (structured) spelling, else the most common."""
    seen = defaultdict(Counter)
    for fs in facts_by_rec.values():
        for f in fs:
            if f["field"] == "ai_tool" and (k := tool_key(f["value"])):
                seen[k][_TOOL_SUFFIX.sub("", f["value"].strip())] += 3 if f["method"] == "structured" else 1
    return {k: c.most_common(1)[0][0] for k, c in seen.items()}


def _ai_detail(facts, involvement, names: dict[str, str]):
    """(autonomy, roles, tools) for AI-involved incidents."""
    if involvement == "none_reported":
        return None, [], []
    autonomy, _ = _pick(facts, "ai_autonomy")
    roles = sorted(r for r, s in _noisy_or(f for f in facts if f["field"] == "ai_role").items() if s >= 0.5)
    tools = {names[k] for f in facts
             if f["field"] == "ai_tool" and f["confidence"] >= 0.5 and (k := tool_key(f["value"])) in names}
    return autonomy, roles, sorted(tools, key=str.lower)


def _third_party(facts, recs, cves: set[str], initial_access, ia_basis, day):
    """(kind, basis, campaign) of third-party involvement.

    basis "reported": a source states it (HHS business-associate flag, VERIS coding,
    text, LLM); "campaign": only membership in a known mass campaign implies it.
    """
    tp = [f for f in facts if f["field"] == "third_party" and f["value"] != "none_reported"]
    kind, _ = _pick([f for f in tp if f["qualifier"] != "inferred"], "third_party")
    basis = "reported" if kind else None
    if not kind and initial_access == "supply_chain" and ia_basis == "reported":
        kind, basis = "unspecified", "reported"
    texts = [t for r in recs for t in (r["title"], r["body"], r["org_name"])]
    camp = tag_campaign(cves, texts, day)
    if not kind and camp:
        kind, basis = camp.kind, "campaign"
    if not kind:
        kind, _ = _pick(tp, "third_party")
        basis = "inferred" if kind else None
    return kind, basis, camp.name if camp else None


def _incident_id(records) -> str:
    anchor = min(records, key=lambda r: (r["first_seen"], r["source"], r["source_key"]))
    return "bw-" + hashlib.sha1(f"{anchor['source']}:{anchor['source_key']}".encode()).hexdigest()[:12]


def _headline_index(records, clusters):
    """org_key -> [(cluster index, day)] for keys distinctive enough to find in headlines."""
    index = defaultdict(list)
    for ci, members in enumerate(clusters):
        for i in members:
            k = org_key(records[i]["org_name"] or "")
            if len(k) >= 6 or (" " in k and len(k) >= 5):
                index[k].append((ci, _rec_day(records[i])))
    return index


# Victim names too generic to find in a headline ("Health", "City Council").
GENERIC_KEYS = {"health", "hospital", "university", "college", "school", "government", "ministry", "police",
                "council", "city", "county", "bank", "insurance", "airport", "court", "clinic", "medical",
                "pharmacy", "group", "company", "services", "solutions", "systems", "global", "international",
                "national", "american", "microsoft", "google", "amazon", "apple", "meta"}


@cache
def _english_words() -> frozenset[str]:
    """Lowercase dictionary words (system word list if present) — single-word victim
    names like "Target" or "Island" are too ambiguous to match in headlines."""
    path = Path("/usr/share/dict/words")
    if not path.exists():
        return frozenset()
    return frozenset(w.strip() for w in path.read_text(errors="ignore").splitlines() if w.strip().islower())


BREACH_HEADLINE = re.compile(r"breach|hack|ransomware|leak|stol|compromis|cyber|extort|expos|intrusion|"
                             r"attack|data security incident|unauthori[sz]ed", re.I)


def _match_news(rec, victim_names, index) -> int | None:
    day = _rec_day(rec)
    candidates = [org_key(v) for v in victim_names]
    if not candidates and rec["llm_hash"]:
        return None  # the LLM read it and named no victim; a headline guess would be worse
    if not candidates:
        # Headline fallback (no LLM victim): only for breach headlines, and only on
        # names specific enough not to collide with everyday words or big brands.
        if not BREACH_HEADLINE.search(rec["title"] or ""):
            return None
        # Every 1-5 word n-gram of capitalized headline words.
        words = re.findall(r"[\w&'.-]+", rec["title"] or "")
        candidates = [org_key(" ".join(words[i:j])) for i in range(len(words))
                      for j in range(i + 1, min(i + 6, len(words) + 1)) if words[i][:1].isupper()]
        words_ = _english_words()
        candidates = [k for k in candidates if k not in GENERIC_KEYS and (" " in k or k not in words_)]
    best = None
    for k in candidates:
        for ci, d in index.get(k, []):
            if abs(d - day) <= NEWS_WINDOW_DAYS and (best is None or len(k) > best[0]):
                best = (len(k), ci)
    return best[1] if best else None


def _apply_links(conn, clusters, records) -> None:
    """Merge leak-site claims with the official notices an LLM judged to be the same
    organization (enrich/linking.py): names that differ too much to cluster by name."""
    from .enrich.linking import confirmed

    where = {records[i]["id"]: ci for ci, members in enumerate(clusters) for i in members}
    for a, b in confirmed(conn):
        ca, cb = where.get(a), where.get(b)
        if ca is None or cb is None or ca == cb:
            continue
        for i in clusters[cb]:
            where[records[i]["id"]] = ca
        clusters[ca].extend(clusters[cb])
        clusters[cb] = []


def _match_lagged(rec, index, by_first_word) -> int | None:
    """Incident for a record filed after the breach (a lawsuit): same organization, the
    latest incident in the years before the filing. Names may differ by a trailing part
    ("Harvard Pilgrim" / "Harvard Pilgrim Health Care"), so word-boundary prefixes match too."""
    key = org_key(rec["org_name"] or "")
    if len(key) < 5 or key in GENERIC_KEYS:
        return None
    day = _rec_day(rec)
    best = None
    for k in by_first_word.get(key.split()[0], ()):
        if not (k == key or k.startswith(key + " ") or key.startswith(k + " ")) or min(len(k), len(key)) < 6:
            continue
        for ci, d in index[k]:
            if day - LAGGED_WINDOW_DAYS <= d <= day + 60:
                cand = (k == key, d, ci)
                best = max(best, cand) if best else cand
    return best[2] if best else None


SAME_COST_MIN_USD = 10_000_000
SAME_COST_TOLERANCE = 0.05
SAME_COST_WINDOW_DAYS = 120
# Retrospective coverage cites a big heist for years ("the $625M Ronin hack"); with a
# matching name, a same-amount report that much later is still the same event.
SAME_COST_NAMED_WINDOW_DAYS = 3 * 365


def _merge_same_heist(clusters, records, facts_by_rec, news_sources) -> None:
    """Merge news-only incidents into another incident reporting the same large loss.

    News names one event many ways ("Ronin Network", "Sky Mavis", "Axie Infinity";
    "LuBian" / "LuBian Mining Pool"), and the names don't match. A large stated cost
    within a few percent, weeks apart, identifies the event better than the name."""
    entries = []  # (cost, day, cluster index, news-only)
    names: dict[int, set[str]] = {}
    for ci, members in enumerate(clusters):
        recs = [records[i] for i in members]
        facts = [f for r in recs for f in facts_by_rec[r["id"]]]
        cost, _ = _cost(facts)
        if cost and cost >= SAME_COST_MIN_USD:
            entries.append((cost, min(_rec_day(r) for r in recs), ci,
                            all(r["source"] in news_sources for r in recs)))
            names[ci] = {org_key(n) for n in [*(r["org_name"] for r in recs),
                                               *(f["value"] for f in facts if f["field"] == "org_name")] if n}
    entries.sort()

    def same_event(ci, cj, day, day2):
        if abs(day2 - day) <= SAME_COST_WINDOW_DAYS:
            return True
        return abs(day2 - day) <= SAME_COST_NAMED_WINDOW_DAYS and any(
            fuzz.token_set_ratio(a, b) >= 85 for a in names[ci] for b in names[cj])
    for a, (cost, day, ci, news_only) in enumerate(entries):
        if not news_only or not clusters[ci]:
            continue
        # Nearest amounts first, in both directions.
        nearby = [e for e in entries if e[2] != ci and abs(e[0] - cost) <= cost * SAME_COST_TOLERANCE]
        for cost2, day2, cj, _ in sorted(nearby, key=lambda e: abs(e[0] - cost)):
            if clusters[cj] and same_event(ci, cj, day, day2):
                clusters[cj].extend(clusters[ci])
                clusters[ci] = []
                break


def resolve(conn: sqlite3.Connection) -> int:
    news_sources = {name for name, cls in REGISTRY.items() if cls.is_news}
    lagged_sources = {name for name, cls in REGISTRY.items() if getattr(cls, "lagged", False)}
    rows = conn.execute("SELECT * FROM source_records").fetchall()
    facts_by_rec = defaultdict(list)
    for f in conn.execute("SELECT * FROM facts"):
        facts_by_rec[f["source_record_id"]].append(f)

    records = [r for r in rows if r["source"] not in news_sources | lagged_sources and r["org_name"]]
    clusters = cluster(records)
    _apply_links(conn, clusters, records)

    # Attach news. Victims named by the LLM ("org_name" facts) that match nothing
    # become news-only incidents; unattributed articles stay unattached.
    index = _headline_index(records, clusters)
    for r in rows:
        if r["source"] not in news_sources:
            continue
        victims = [f["value"] for f in facts_by_rec[r["id"]] if f["field"] == "org_name"]
        ci = _match_news(r, victims, index)
        if ci is not None:
            clusters[ci].append(len(records))
            records.append(r)
        elif victims:
            # New news-only incident; register its victim so later articles about it join it.
            clusters.append([len(records)])
            records.append(r)
            k = org_key(victims[0])
            if len(k) >= 3:
                index[k].append((len(clusters) - 1, _rec_day(r)))

    # Attach lawsuits (and other records filed long after the breach) by name, not date.
    by_first_word = defaultdict(list)
    for k in index:
        by_first_word[k.split()[0]].append(k)
    for r in rows:
        if r["source"] not in lagged_sources or not r["org_name"]:
            continue
        ci = _match_lagged(r, index, by_first_word)
        if ci is None:
            clusters.append([])
            ci = len(clusters) - 1
            if k := org_key(r["org_name"]):
                index[k].append((ci, _rec_day(r)))
                by_first_word[k.split()[0]].append(k)
        clusters[ci].append(len(records))
        records.append(r)

    _merge_same_heist(clusters, records, facts_by_rec, news_sources)

    intel = {row["cve"]: row for row in conn.execute("SELECT * FROM cve_intel")}
    load_attribution(conn, DB_PATH)
    attributor = Attributor(conn)
    ai_tool_names = tool_names(facts_by_rec)
    conn.execute("DELETE FROM incidents")
    conn.execute("UPDATE source_records SET incident_id = NULL")
    ts = now()
    for members in clusters:
        if not members:
            continue  # merged into another cluster
        recs = [records[i] for i in members]
        facts = [f for r in recs for f in facts_by_rec[r["id"]]]
        inc_id = _incident_id(recs)

        named = [r for r in recs if r["org_name"]]
        named.sort(key=lambda r: NAME_PRIORITY.index(r["source"]) if r["source"] in NAME_PRIORITY else 99)
        org_name = (named[0]["org_name"] if named
                    else next(f["value"] for f in facts if f["field"] == "org_name"))
        domain = next((r["org_domain"] for r in recs if r["org_domain"]), None)
        event_date = min((r["event_date"] for r in recs if r["event_date"]), default=None)
        reported_date = min((r["reported_date"] for r in recs if r["reported_date"]), default=None)

        # A cause some source states beats any proxy-based inference, whatever the scores.
        reported_ia = [f for f in facts if f["field"] == "initial_access" and f["qualifier"] != "inferred"]
        initial_access, ia_conf = _pick(reported_ia, "initial_access")
        ia_basis = "reported" if initial_access else None
        cves = sorted({f["value"].upper() for f in facts if f["field"] == "cve"})
        # Date the timing on the records that name the CVE (not every record merged in).
        # A month- or year-only date is a range: classify at both ends and keep the
        # label only if they agree, so imprecision yields "unknown", never a guess.
        cve_rec_ids = {f["source_record_id"] for f in facts if f["field"] == "cve"}
        dated = [r for r in recs if r["id"] in cve_rec_ids and r["event_date"]]
        cve_intel = [intel[c] for c in cves if c in intel]
        earliest = min((r["event_date"] for r in dated), default=None)
        latest = min((latest_possible(r["event_date"], r["event_precision"]) for r in dated), default=None)
        timing = exploit_timing(cve_intel, earliest)
        if timing != exploit_timing(cve_intel, latest):
            timing = None
        timing_basis = "cve_dates" if timing else None
        if cves and initial_access is None:
            initial_access, ia_conf, ia_basis = "vuln_exploit", 0.5, "reported"  # a source named the exploited CVE
        if initial_access is None:
            initial_access, ia_conf = _pick(facts, "initial_access")
            ia_basis = "inferred" if initial_access else None
        # Re-canonicalize at resolve time: older facts may predate alias fixes.
        actor_scores = _noisy_or({**dict(f), "value": canonicalize(f["value"], DB_PATH)}
                                 for f in facts if f["field"] == "threat_actor")
        actors = sorted(a for a, s in actor_scores.items() if s >= MIN_SCORE["threat_actor"])
        records_affected, scope = _records_affected(facts)
        cost, cost_kind = _cost(facts)
        data_scores = _noisy_or(f for f in facts if f["field"] == "data_type")
        summary = next((f["value"] for f in facts if f["field"] == "summary"), None)
        third_party, tp_basis, campaign = _third_party(facts, recs, set(cves), initial_access, ia_basis,
                                                       event_date or reported_date)
        if timing is None and (cves or campaign):
            # Campaign exploitation windows, dated by when each victim says it was breached
            # (leak-site posting and article dates are when it was claimed or reported).
            # Day-precision only: campaign windows are days long, and month-coded dates (VCDB codes
            # MOVEit victims "June 2023", when they learned of it) would misfile May victims as n-days.
            breach_dated = [r for r in recs if r["event_date"] and r["source"] not in UNDATED_EVENT_SOURCES
                            and r["event_precision"] == "day"]
            timing, timing_basis = classify(
                windows_for(set(cves), campaign),
                min((r["event_date"] for r in breach_dated), default=None),
                min((latest_possible(r["event_date"], r["event_precision"]) for r in breach_dated), default=None))
        ai = _ai(facts)
        ai_autonomy, ai_roles, ai_tools = _ai_detail(facts, ai, ai_tool_names)
        attr = attributor.for_incident(facts, actors)

        conn.execute(
            """INSERT INTO incidents (id, org_name, org_key, org_domain, event_date, reported_date, country, sector,
                   initial_access, initial_access_confidence, initial_access_basis, attack_type, cves, exploit_timing,
                   ai_involvement, threat_actors, records_affected, records_scope, cost_usd, cost_kind, data_types,
                   sources, source_count, summary, third_party, third_party_basis, campaign, ai_autonomy, ai_roles,
                   ai_tools, actor_country, state_link, state_basis, attribution_basis, attribution_contested,
                   attributors, exploit_timing_basis, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (inc_id, org_name, org_key(org_name), domain, event_date, reported_date,
             _pick(facts, "country")[0], _pick(facts, "sector")[0], initial_access, ia_conf, ia_basis,
             _pick(facts, "attack_type")[0], json.dumps(cves),
             timing if initial_access == "vuln_exploit" else None, ai, json.dumps(actors),
             records_affected, scope, cost, cost_kind,
             json.dumps(sorted(d for d, s in data_scores.items() if s >= MIN_SCORE["data_type"])),
             json.dumps(sorted({r["source"] for r in recs})), len(recs), summary, third_party, tp_basis,
             campaign, ai_autonomy, json.dumps(ai_roles), json.dumps(ai_tools), attr.country, attr.state_link,
             attr.state_basis, attr.basis, int(attr.contested), json.dumps(attr.attributors),
             timing_basis if initial_access == "vuln_exploit" and timing else None, ts),
        )
        conn.executemany("UPDATE source_records SET incident_id = ? WHERE id = ?", [(inc_id, r["id"]) for r in recs])
    conn.commit()
    return sum(1 for c in clusters if c)
