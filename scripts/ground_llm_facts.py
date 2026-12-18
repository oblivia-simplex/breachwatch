"""Drop stored LLM facts whose verbatim evidence isn't in their record's text.

New LLM output is checked as it's stored (llm.grounded); this applies the same check
to facts extracted before that existed. Idempotent; --dry-run only reports.

    uv run python scripts/ground_llm_facts.py [--dry-run]
"""

import sys
from collections import Counter

from breachcomber import db
from breachcomber.enrich.llm import grounded, model_text
from breachcomber.models import Fact


def main(dry_run: bool) -> None:
    conn = db.connect()
    rows = conn.execute(
        """SELECT f.id, f.source_record_id, f.field, f.value, f.qualifier, f.method, f.confidence, f.evidence,
                  s.title, s.body
           FROM facts f JOIN source_records s ON s.id = f.source_record_id
           WHERE f.method = 'llm' AND f.evidence IS NOT NULL AND f.evidence != ''""").fetchall()
    drop, by_field = [], Counter()
    for r in rows:
        fact = Fact(r["field"], r["value"], r["method"], r["confidence"], r["qualifier"], r["evidence"])
        if not grounded([fact], model_text(r["title"], r["body"])):
            drop.append(r["id"])
            by_field[r["field"]] += 1
    print(f"{len(drop)} of {len(rows)} evidence-bearing LLM facts lack their quote in the text: {dict(by_field)}")
    if drop and not dry_run:
        conn.executemany("DELETE FROM facts WHERE id = ?", [(i,) for i in drop])
        conn.commit()
        print("deleted; run `breachcomber resolve` to rebuild incidents")


if __name__ == "__main__":
    main("--dry-run" in sys.argv)
