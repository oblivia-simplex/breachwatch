"""Compare the local model (wintermute) with the Anthropic pass already stored in the DB.

For every record the Anthropic model processed (llm_hash set), run:
  triage   - local_llm.triage: is_breach_report + victim_org
  extract  - the Anthropic pass's own system prompt, schema cut to the compared fields
and score agreement on: is_breach_report, victim_org, initial_access, ai_involvement.

Results are cached in a JSONL file (one line per record) so runs can resume.

    uv run python scripts/eval_local_llm.py [--limit N] [--out PATH] [--report-only]
"""

import argparse
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

from rapidfuzz import fuzz

from breachcomber import db
from breachcomber.enrich import llm, local_llm
from breachcomber.normalize import org_key

EXTRACT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["is_breach_report", "victim_org", "initial_access", "initial_access_evidence",
                 "ai_involvement", "ai_evidence"],
    "properties": {k: llm.SCHEMA["properties"][k] for k in
                   ("is_breach_report", "victim_org", "initial_access", "ai_involvement")}
    # Bounded quotes: an unbounded string lets a small model loop until max_tokens.
    | {"initial_access_evidence": {"type": "string", "maxLength": 300},
       "ai_evidence": {"type": "string", "maxLength": 300}},
}


def reference(conn, row) -> dict:
    """The Anthropic pass's labels for a record, reconstructed from its llm facts."""
    facts = conn.execute("SELECT field, value FROM facts WHERE source_record_id = ? AND method = 'llm'",
                         (row["id"],)).fetchall()
    by = {}
    for f in facts:
        by.setdefault(f["field"], f["value"])
    return {
        # to_facts() writes nothing for a non-report, so no llm facts means "not a breach report".
        "is_breach_report": bool(facts),
        "victim_org": by.get("org_name", ""),
        "initial_access": by.get("initial_access", "unknown"),
        "ai_involvement": by.get("ai_involvement", "none_reported"),
    }


def same_org(a: str, b: str) -> bool:
    ka, kb = org_key(a or ""), org_key(b or "")
    if not ka and not kb:
        return True
    if not ka or not kb:
        return False
    return ka == kb or fuzz.token_set_ratio(ka, kb) >= 85


def run(args):
    conn = db.connect()
    rows = conn.execute(
        """SELECT * FROM source_records WHERE llm_hash IS NOT NULL ORDER BY id""" +
        (f" LIMIT {int(args.limit)}" if args.limit else "")
    ).fetchall()
    if args.per_source:
        # Stratified, reproducible sample: the model serves one request at a time.
        rng = random.Random(0)
        by_source = {}
        for row in rows:
            by_source.setdefault(row["source"], []).append(row)
        rows = [r for rs in by_source.values() for r in rng.sample(rs, min(len(rs), args.per_source))]
    out = Path(args.out)
    done = {json.loads(line)["id"] for line in out.read_text().splitlines()} if out.exists() else set()
    with out.open("a") as fh:
        for i, row in enumerate(rows, 1):
            if row["id"] in done:
                continue
            text = "\n\n".join(filter(None, [row["title"], row["body"]]))
            t0 = time.monotonic()
            tri = local_llm.triage(text)
            t1 = time.monotonic()
            ext = local_llm.extract(text, llm.SYSTEM, EXTRACT_SCHEMA, max_tokens=1500)
            t2 = time.monotonic()
            fh.write(json.dumps({
                "id": row["id"], "source": row["source"], "title": row["title"], "chars": len(text),
                "ref": reference(conn, row),
                "triage": None if tri is None else {"is_breach_report": tri[0], "victim_org": tri[1]},
                "extract": ext, "secs": [round(t1 - t0, 2), round(t2 - t1, 2)],
            }) + "\n")
            fh.flush()
            if i % 25 == 0:
                print(f"{i}/{len(rows)}", file=sys.stderr)


def report(path: str):
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    print(f"records: {len(rows)}  by source: {dict(Counter(r['source'] for r in rows))}")
    secs = [r["secs"] for r in rows]
    print(f"mean seconds: triage {sum(s[0] for s in secs) / len(secs):.1f}, extract {sum(s[1] for s in secs) / len(secs):.1f}")
    print(f"failures: triage {sum(r['triage'] is None for r in rows)}, extract {sum(r['extract'] is None for r in rows)}")

    def confusion(name, get):
        pairs = [(r["ref"]["is_breach_report"], get(r)) for r in rows if get(r) is not None]
        c = Counter(pairs)
        n = len(pairs)
        agree = c[(True, True)] + c[(False, False)]
        print(f"\n[{name}] is_breach_report agreement {agree}/{n} = {agree / n:.1%}")
        print(f"  opus T / local T {c[(True, True)]}, opus T / local F {c[(True, False)]} (would be wrongly skipped), "
              f"opus F / local T {c[(False, True)]}, opus F / local F {c[(False, False)]}")

    confusion("triage", lambda r: r["triage"] and r["triage"]["is_breach_report"])
    confusion("extract", lambda r: r["extract"] and r["extract"]["is_breach_report"])

    both = [r for r in rows if r["ref"]["is_breach_report"]]
    for name, get in (("triage", lambda r: r["triage"] and r["triage"]["victim_org"]),
                      ("extract", lambda r: r["extract"] and r["extract"]["victim_org"])):
        scored = [r for r in both if get(r) is not None]
        ok = sum(same_org(r["ref"]["victim_org"], get(r)) for r in scored)
        print(f"\n[{name}] victim_org agreement on Opus breach reports: {ok}/{len(scored)} = {ok / len(scored):.1%}")

    ext = [r for r in both if r["extract"]]
    for field, unknown in (("initial_access", "unknown"), ("ai_involvement", "none_reported")):
        c = Counter((r["ref"][field], r["extract"][field]) for r in ext)
        agree = sum(v for (a, b), v in c.items() if a == b)
        print(f"\n[extract] {field} agreement on Opus breach reports: {agree}/{len(ext)} = {agree / len(ext):.1%}")
        known = [r for r in ext if r["ref"][field] != unknown]
        hit = sum(r["ref"][field] == r["extract"][field] for r in known)
        print(f"  when Opus assigned a value: {hit}/{len(known)} = {hit / max(1, len(known)):.1%}; "
              f"local assigned a value Opus left {unknown}: "
              f"{sum(r['ref'][field] == unknown and r['extract'][field] != unknown for r in ext)}")
        print("  top disagreements (opus -> local):",
              ", ".join([f"{a}->{b} x{v}" for (a, b), v in c.most_common() if a != b][:8]))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--limit", type=int)
    p.add_argument("--per-source", type=int, help="random sample of at most N records per source")
    p.add_argument("--out", default="data/eval_local_llm.jsonl")
    p.add_argument("--report-only", action="store_true")
    a = p.parse_args()
    if not a.report_only:
        if reason := local_llm.unavailable():
            sys.exit(reason)
        run(a)
    report(a.out)
