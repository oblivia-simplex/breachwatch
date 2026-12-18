"""Compare DeepSeek with the Anthropic pass already stored in the DB.

Runs enrich/deepseek.extract (same prompt and schema as the Anthropic pass) over
records the Anthropic model processed, under a hard spend cap, and scores
per-field agreement. Results are cached in JSONL so runs resume.

    uv run python scripts/eval_deepseek.py [--cap-usd 3] [--limit N] [--report-only]
"""

import argparse
import json
import sys
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

from breachcomber import db
from breachcomber.enrich import actors, deepseek
from eval_local_llm import same_org  # noqa: E402  (scripts/ is on sys.path when run as a script)


def reference(conn, row) -> dict:
    facts = conn.execute("SELECT field, value FROM facts WHERE source_record_id = ? AND method = 'llm'",
                         (row["id"],)).fetchall()
    first = {}
    for f in facts:
        first.setdefault(f["field"], f["value"])
    return {
        "is_breach_report": bool(facts),
        "victim_org": first.get("org_name", ""),
        "initial_access": first.get("initial_access", "unknown"),
        "ai_involvement": first.get("ai_involvement", "none_reported"),
        "threat_actors": sorted({f["value"] for f in facts if f["field"] == "threat_actor"}),
        "records_affected": int(first["records_affected"]) if "records_affected" in first else None,
    }


def run(args):
    conn = db.connect()
    rows = conn.execute(
        "SELECT * FROM source_records WHERE llm_hash IS NOT NULL AND source IN ('news', 'hackingincidents_ai', 'hibp', 'hhs_ocr') "
        "ORDER BY id" + (f" LIMIT {int(args.limit)}" if args.limit else "")
    ).fetchall()
    out = Path(args.out)
    prior = [json.loads(line) for line in out.read_text().splitlines()] if out.exists() else []
    done = {r["id"] for r in prior}
    spent = sum(r["cost_usd"] for r in prior)
    refs = {row["id"]: reference(conn, row) for row in rows}
    lock = threading.Lock()
    stop = threading.Event()
    client = httpx.Client(timeout=120)

    def work(row):
        nonlocal spent
        if stop.is_set():
            return None
        with lock:
            # Leave headroom for calls in flight (~$0.002 each at worst).
            if spent > args.cap_usd - 0.05:
                stop.set()
                return None
        text = "\n\n".join(filter(None, [row["title"], row["body"]]))
        r = deepseek.extract_detailed(text, client=client)
        with lock:
            spent += r.cost_usd
        return {"id": row["id"], "source": row["source"], "title": row["title"], "ref": refs[row["id"]],
                "out": r.extraction.model_dump() if r.extraction else None, "error": r.error,
                "tokens": [r.prompt_cache_hit, r.prompt_cache_miss, r.completion],
                "cost_usd": r.cost_usd, "secs": r.seconds}

    todo = [row for row in rows if row["id"] not in done]
    with out.open("a") as fh, ThreadPoolExecutor(max_workers=8) as pool:
        for i, res in enumerate(pool.map(work, todo), 1):
            if res:
                fh.write(json.dumps(res) + "\n")
            if i % 100 == 0:
                print(f"{i}/{len(todo)} spent ${spent:.3f}", file=sys.stderr)
    client.close()
    print(f"spent ${spent:.4f} (cap ${args.cap_usd}); stopped early: {stop.is_set()}", file=sys.stderr)


def report(path: str):
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    ok = [r for r in rows if r["out"]]
    cost = sum(r["cost_usd"] for r in rows)
    tok = [sum(r["tokens"][i] for r in rows) for i in range(3)]
    print(f"records {len(rows)} by source {dict(Counter(r['source'] for r in rows))}")
    print(f"invalid/failed outputs {len(rows) - len(ok)} ({(len(rows) - len(ok)) / len(rows):.1%}): "
          f"{dict(Counter((r['error'] or '').split(' (')[0] for r in rows if not r['out']))}")
    print(f"cost ${cost:.4f} total, ${cost / len(rows):.5f}/record (peak rates); tokens cache-hit/miss/out {tok}")
    print(f"mean latency {sum(r['secs'] for r in rows) / len(rows):.1f}s")

    def score(name, subset, eq):
        n = len(subset)
        hit = sum(eq(r) for r in subset)
        print(f"  {name}: {hit}/{n} = {hit / max(1, n):.1%}")

    for label, subset in (("news+ledger", [r for r in ok if r["source"] in ("news", "hackingincidents_ai")]),
                          ("hibp", [r for r in ok if r["source"] == "hibp"]),
                          ("hhs_ocr", [r for r in ok if r["source"] == "hhs_ocr"])):
        if not subset:
            continue
        print(f"\n[{label}] n={len(subset)}")
        score("is_breach_report", subset, lambda r: r["ref"]["is_breach_report"] == r["out"]["is_breach_report"])
        both = [r for r in subset if r["ref"]["is_breach_report"] and r["out"]["is_breach_report"]]
        score("victim_org (both say report)", both, lambda r: same_org(r["ref"]["victim_org"], r["out"]["victim_org"]))
        score("initial_access", both, lambda r: r["ref"]["initial_access"] == r["out"]["initial_access"])
        score("ai_involvement", both, lambda r: r["ref"]["ai_involvement"] == r["out"]["ai_involvement"])
        canon = lambda names: sorted({actors.canonicalize(a, db.DB_PATH) for a in names})  # noqa: E731
        score("threat_actors (same set)", both, lambda r: r["ref"]["threat_actors"] == canon(r["out"]["threat_actors"]))
        score("records_affected (exact)", both, lambda r: r["ref"]["records_affected"] == r["out"]["records_affected"])
        for field in ("initial_access", "ai_involvement"):
            c = Counter((r["ref"][field], r["out"][field]) for r in both if r["ref"][field] != r["out"][field])
            print(f"  {field} disagreements (opus -> deepseek):", ", ".join(f"{a}->{b} x{v}" for (a, b), v in c.most_common(8)))
        c = Counter((r["ref"]["is_breach_report"], r["out"]["is_breach_report"]) for r in subset)
        print(f"  is_breach_report opus->deepseek: T->F {c[(True, False)]}, F->T {c[(False, True)]}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--cap-usd", type=float, default=3.0)
    p.add_argument("--limit", type=int)
    p.add_argument("--out", default="data/eval_deepseek.jsonl")
    p.add_argument("--report-only", action="store_true")
    a = p.parse_args()
    if not a.report_only:
        if reason := deepseek.unavailable():
            sys.exit(reason)
        run(a)
    report(a.out)
