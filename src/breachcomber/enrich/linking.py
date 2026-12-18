"""Link leak-site claims to official breach notices that name resolution missed.

Leak sites often name a victim by its domain ("mmtransport.com") or a short brand,
while the notice uses the legal name ("M & M Transport Services LLC"), so the
name-and-date clustering in resolve.py leaves the two as separate incidents. For each
unmatched claim this retrieves the closest notices (fuzzy match on name variants,
including the domain's main label, within a plausible date window) and asks an LLM
whether they are the same organization. Every verdict is stored, so no pair is judged
twice, and resolve merges the pairs judged "yes".
"""

import json
import logging
import re
import sqlite3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date

import numpy as np
import tldextract
from rapidfuzz import fuzz, process

from ..config import DEEPSEEK_BUDGET_USD
from ..normalize import org_key
from . import deepseek, llm

log = logging.getLogger("breachcomber.linking")

LEAK_SOURCES = ("ransomware_live",)
# Official notices that name the organization.
NOTICE_SOURCES = ("ca_ag", "wa_ag", "in_ag", "mt_doj", "vt_ag", "de_ag", "ia_ag", "hhs_ocr", "sec_tracker", "tw_mops", "br_cvm",
                  "ma_ocabr", "md_ag", "nh_doj", "sc_dca", "tx_ag", "me_ag", "or_doj", "ri_ag")
NOTICE_LABEL = {"ca_ag": "California AG", "wa_ag": "Washington AG", "in_ag": "Indiana AG", "mt_doj": "Montana DOJ",
                "vt_ag": "Vermont AG", "de_ag": "Delaware DOJ", "ia_ag": "Iowa AG",
                "hhs_ocr": "HHS OCR (US health)", "sec_tracker": "SEC 8-K",
                "tw_mops": "Taiwan stock exchange material announcement (重大訊息)",
                "br_cvm": "Brazil CVM material fact / market notice (Fato Relevante)",
                "ma_ocabr": "Massachusetts OCABR", "md_ag": "Maryland AG", "nh_doj": "New Hampshire DOJ",
                "sc_dca": "South Carolina DCA", "tx_ag": "Texas AG", "me_ag": "Maine AG", "or_doj": "Oregon DOJ",
                "ri_ag": "Rhode Island AG"}
# Exchange filings by country; every other notice source is American.
NOTICE_COUNTRY = {"tw_mops": "TW", "br_cvm": "BR"}
# Notices come weeks to months after a claim; occasionally before it.
WINDOW = (-120, 730)
CANDIDATES_PER_CLAIM = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS record_links (
    leak_record_id INTEGER NOT NULL,
    notice_record_id INTEGER NOT NULL,
    verdict TEXT NOT NULL,            -- yes | no | unsure
    reason TEXT,
    model TEXT NOT NULL,
    judged_at TEXT NOT NULL,
    PRIMARY KEY (leak_record_id, notice_record_id)
);
"""

JUDGE = """You decide whether two records describe the same organization (the same legal entity or
its direct brand), to match a ransomware leak-site claim to an official disclosure: a US data-breach
notice or a listed company's stock-exchange filing. Names may be in different languages or scripts.
Different organizations with similar names are NOT the same; when in doubt, answer "no" or
"unsure". Reply with JSON: {"same": "yes" | "no" | "unsure", "reason": "<one short sentence>"}"""

_ext = tldextract.TLDExtract(suffix_list_urls=())


def _squash(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _variants(name: str | None, domain: str | None) -> set[str]:
    out = {_squash(org_key(name))} if name else set()
    looks_like_domain = name and re.search(r"\.[a-z]{2,}$", name.lower())
    for d in filter(None, [domain, name if looks_like_domain else None]):
        out.add(_squash(_ext(d.lower()).domain))
    return {v for v in out if len(v) >= 5}


def _day(s: str | None) -> int | None:
    try:
        return date.fromisoformat((s or "")[:10]).toordinal()
    except ValueError:
        return None


def pending_pairs(conn: sqlite3.Connection) -> list[tuple[sqlite3.Row, dict, sqlite3.Row]]:
    """(claim record, claim payload, notice record) pairs to judge: claims and notices whose
    incidents don't already pair a claim with a notice, not judged before."""
    conn.executescript(SCHEMA)
    judged = {(a, b) for a, b in conn.execute("SELECT leak_record_id, notice_record_id FROM record_links")}
    notice_q = ",".join("?" * len(NOTICE_SOURCES))
    has_notice = f"EXISTS (SELECT 1 FROM json_each(i.sources) x WHERE x.value IN ({notice_q}))"
    claims = conn.execute(
        f"""SELECT s.* FROM source_records s JOIN incidents i ON i.id = s.incident_id
            WHERE s.source = 'ransomware_live' AND NOT {has_notice}""", NOTICE_SOURCES).fetchall()
    notices = conn.execute(
        f"""SELECT s.* FROM source_records s JOIN incidents i ON i.id = s.incident_id
            WHERE s.source IN ({notice_q}) AND s.org_name IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM json_each(i.sources) x WHERE x.value = 'ransomware_live')""",
        NOTICE_SOURCES).fetchall()
    # A notice can be found under its name, its domain label or (exchange filings) its English name.
    # Notices are bucketed by country so a claim is only compared with notices it could match.
    buckets: dict[str, tuple[list[str], list[int]]] = {}
    for i, n in enumerate(notices):
        p = json.loads(n["payload"] or "{}")
        keys, owner = buckets.setdefault(NOTICE_COUNTRY.get(n["source"], "US"), ([], []))
        for v in _variants(n["org_name"], n["org_domain"]) | _variants(p.get("en_name"), None):
            keys.append(v)
            owner.append(i)
    queries: dict[str, list[tuple[int, str]]] = {cc: [] for cc in buckets}
    payloads = []
    for ci, c in enumerate(claims):
        p = json.loads(c["payload"])
        payloads.append(p)
        country = (p.get("country") or "").upper()
        for cc in ([country] if country else buckets):
            if cc in buckets:
                queries[cc] += [(ci, v) for v in _variants(p.get("victim") or c["org_name"], p.get("domain"))]
    found: dict[int, dict[int, float]] = {}
    for cc, qs in queries.items():
        keys, owner = buckets[cc]
        for start in range(0, len(qs), 1000):
            batch = qs[start:start + 1000]
            # partial_ratio on squashed strings finds a domain label ("bronsteincarmona") inside a name
            scores = process.cdist([v for _, v in batch], keys, scorer=fuzz.partial_ratio, score_cutoff=90,
                                   dtype=np.uint8, workers=-1)
            for (ci, v), row in zip(batch, scores.astype(int)):
                hits = np.nonzero(row)[0]
                d1 = _day(claims[ci]["reported_date"] or claims[ci]["event_date"])
                for k in hits[np.argsort(-row[hits])][:8]:
                    if abs(len(keys[k]) - len(v)) > max(25, 2 * len(v)):
                        continue
                    idx = owner[k]
                    d2 = _day(notices[idx]["reported_date"] or notices[idx]["event_date"])
                    if d1 and d2 and WINDOW[0] <= d2 - d1 <= WINDOW[1]:
                        found.setdefault(ci, {})[idx] = max(int(row[k]), found.get(ci, {}).get(idx, 0))
    pairs = []
    for ci, hits in found.items():
        c = claims[ci]
        for idx in sorted(hits, key=lambda i: -hits[i])[:CANDIDATES_PER_CLAIM]:
            if (c["id"], notices[idx]["id"]) not in judged:
                pairs.append((c, payloads[ci], notices[idx]))
    return pairs


def _judge(claim: sqlite3.Row, p: dict, notice: sqlite3.Row) -> tuple[dict | None, Counter]:
    text = json.dumps({
        "leak_site_claim": {"victim": p.get("victim"), "domain": p.get("domain"), "sector": p.get("activity"),
                            "description": p.get("description"), "country": p.get("country"),
                            "claimed": (claim["reported_date"] or claim["event_date"] or "")[:10]},
        "official_notice": {"organization": notice["org_name"], "filed_with": NOTICE_LABEL[notice["source"]],
                            "english_name": json.loads(notice["payload"] or "{}").get("en_name"),
                            "domain": notice["org_domain"],
                            "reported": notice["reported_date"], "breach_date": notice["event_date"],
                            "notice_excerpt": (notice["body"] or "")[:300]}}, ensure_ascii=False)
    body = {"model": deepseek.MODEL, "response_format": {"type": "json_object"}, "temperature": 0,
            "messages": [{"role": "system", "content": JUDGE}, {"role": "user", "content": text}]}
    data, err = deepseek._post(deepseek._http(), body)
    if err or not data:
        return None, Counter()
    u = data.get("usage", {})
    usage = Counter(calls=1, input_tokens=u.get("prompt_tokens", 0), output_tokens=u.get("completion_tokens", 0))
    try:
        verdict = json.loads(data["choices"][0]["message"]["content"])
    except (KeyError, ValueError):
        return None, usage
    return (verdict if verdict.get("same") in ("yes", "no", "unsure") else None), usage


def run(conn: sqlite3.Connection, budget: int = 500, workers: int = 8) -> Counter:
    """Judge up to `budget` new candidate pairs. Returns verdict counts."""
    if deepseek.unavailable():
        return Counter()
    if llm.spent(conn, "deepseek") >= DEEPSEEK_BUDGET_USD:
        log.warning("linking: DeepSeek budget reached")
        return Counter()
    pairs = pending_pairs(conn)[:budget]
    counts, usage = Counter(), Counter()
    with ThreadPoolExecutor(workers) as pool:
        for (claim, _, notice), (verdict, u) in zip(pairs, pool.map(lambda t: _judge(*t), pairs)):
            usage += u
            if verdict is None:
                continue
            counts[verdict["same"]] += 1
            conn.execute("INSERT OR REPLACE INTO record_links VALUES (?,?,?,?,?,datetime('now'))",
                         (claim["id"], notice["id"], verdict["same"], verdict.get("reason"), deepseek.MODEL))
            if sum(counts.values()) % 200 == 0:
                conn.commit()  # don't hold the write lock for the whole run
    conn.commit()
    if usage["calls"]:
        llm.record_usage(conn, usage, "linking", model=deepseek.MODEL)
    log.info("linking: %d pairs judged %s", sum(counts.values()), dict(counts))
    return counts


def confirmed(conn: sqlite3.Connection) -> list[tuple[int, int]]:
    conn.executescript(SCHEMA)
    return conn.execute("SELECT leak_record_id, notice_record_id FROM record_links WHERE verdict = 'yes'").fetchall()
