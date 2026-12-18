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

import tldextract
from rapidfuzz import fuzz, process

from ..config import DEEPSEEK_BUDGET_USD
from ..normalize import org_key
from . import deepseek, llm

log = logging.getLogger("breachwatch.linking")

LEAK_SOURCES = ("ransomware_live",)
# Official notices that name the organization.
NOTICE_SOURCES = ("ca_ag", "wa_ag", "in_ag", "mt_doj", "vt_ag", "de_ag", "ia_ag", "hhs_ocr", "sec_tracker")
NOTICE_LABEL = {"ca_ag": "California AG", "wa_ag": "Washington AG", "in_ag": "Indiana AG", "mt_doj": "Montana DOJ",
                "vt_ag": "Vermont AG", "de_ag": "Delaware DOJ", "ia_ag": "Iowa AG",
                "hhs_ocr": "HHS OCR (US health)", "sec_tracker": "SEC 8-K"}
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
its direct brand), to match a ransomware leak-site claim to an official US data-breach notice.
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
    keys = [_squash(org_key(n["org_name"])) for n in notices]
    pairs = []
    for c in claims:
        p = json.loads(c["payload"])
        d1 = _day(c["reported_date"] or c["event_date"])
        found: dict[int, float] = {}
        for v in _variants(p.get("victim") or c["org_name"], p.get("domain")):
            # partial_ratio on squashed strings finds a domain label ("bronsteincarmona") inside a name
            for _, score, idx in process.extract(v, keys, scorer=fuzz.partial_ratio, limit=8, score_cutoff=90):
                if len(keys[idx]) < 5 or abs(len(keys[idx]) - len(v)) > max(25, 2 * len(v)):
                    continue
                d2 = _day(notices[idx]["reported_date"] or notices[idx]["event_date"])
                if d1 and d2 and WINDOW[0] <= d2 - d1 <= WINDOW[1]:
                    found[idx] = max(score, found.get(idx, 0))
        for idx in sorted(found, key=lambda i: -found[i])[:CANDIDATES_PER_CLAIM]:
            if (c["id"], notices[idx]["id"]) not in judged:
                pairs.append((c, p, notices[idx]))
    return pairs


def _judge(claim: sqlite3.Row, p: dict, notice: sqlite3.Row) -> tuple[dict | None, Counter]:
    text = json.dumps({
        "leak_site_claim": {"victim": p.get("victim"), "domain": p.get("domain"), "sector": p.get("activity"),
                            "description": p.get("description"), "country": p.get("country"),
                            "claimed": (claim["reported_date"] or claim["event_date"] or "")[:10]},
        "official_notice": {"organization": notice["org_name"], "filed_with": NOTICE_LABEL[notice["source"]],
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
    conn.commit()
    if usage["calls"]:
        llm.record_usage(conn, usage, "linking", model=deepseek.MODEL)
    log.info("linking: %d pairs judged %s", sum(counts.values()), dict(counts))
    return counts


def confirmed(conn: sqlite3.Connection) -> list[tuple[int, int]]:
    conn.executescript(SCHEMA)
    return conn.execute("SELECT leak_record_id, notice_record_id FROM record_links WHERE verdict = 'yes'").fetchall()
