"""Orchestration: ingest -> extract facts -> CVE intel -> (LLM) -> resolve."""

import logging
import sqlite3
import time
import traceback
from datetime import UTC, date, datetime, timedelta

from . import config, db
from .models import Fact
from .enrich import actors, cve, rules
from .sources import REGISTRY
from .sources.base import Source

log = logging.getLogger("breachcomber")

# Re-fetch this far behind the last successful run so late edits upstream are caught.
OVERLAP_DAYS = 14
ACTOR_REFRESH_DAYS = 7


def _start_run(conn, task) -> int:
    cur = conn.execute("INSERT INTO runs (task, started_at) VALUES (?, ?)", (task, db.now()))
    conn.commit()
    return cur.lastrowid


def _finish_run(conn, run_id, status, n_new=None, n_updated=None, error=None):
    conn.execute("UPDATE runs SET finished_at = ?, status = ?, n_new = ?, n_updated = ?, error = ? WHERE id = ?",
                 (db.now(), status, n_new, n_updated, error, run_id))
    conn.commit()


def _since(conn, source_name) -> str | None:
    row = conn.execute("SELECT MAX(started_at) FROM runs WHERE task = ? AND status = 'ok'",
                       (f"ingest:{source_name}",)).fetchone()
    if not row[0]:
        return None
    return (date.fromisoformat(row[0][:10]) - timedelta(days=OVERLAP_DAYS)).isoformat()


def ingest(conn: sqlite3.Connection, source: Source, full: bool = False) -> tuple[int, int]:
    since = None if full else _since(conn, source.name)
    run_id = _start_run(conn, f"ingest:{source.name}")
    counts = {"new": 0, "updated": 0, "unchanged": 0}
    last_commit = last_rec = time.monotonic()
    try:
        for i, rec in enumerate(source.fetch(since), 1):
            slow = time.monotonic() - last_rec > 0.5  # e.g. one page fetch per record
            counts[db.upsert_record(conn, source.name, rec)] += 1
            # Commit every 500 records, and at once for slow sources so the
            # write lock isn't held while the next record is fetched.
            if i % 500 == 0 or slow or time.monotonic() - last_commit > 2:
                conn.commit()
                last_commit = time.monotonic()
            last_rec = time.monotonic()
            if i % 500 == 0:
                log.info("%s: %d records (%d new)", source.name, i, counts["new"])
    except Exception as e:
        conn.commit()
        _finish_run(conn, run_id, "error", counts["new"], counts["updated"], f"{e!r}\n{traceback.format_exc()}")
        raise
    _finish_run(conn, run_id, "ok", counts["new"], counts["updated"])
    log.info("%s: done since=%s %s", source.name, since or "start", counts)
    return counts["new"], counts["updated"]


def _due(conn: sqlite3.Connection, task: str, hours: float) -> bool:
    row = conn.execute("SELECT MAX(finished_at) FROM runs WHERE task = ? AND status = 'ok'", (task,)).fetchone()
    if not row[0]:
        return True
    return (datetime.fromisoformat(row[0]) - datetime.now(UTC)).total_seconds() < -hours * 3600


def refresh_actors(conn: sqlite3.Connection, force: bool = False) -> None:
    row = conn.execute("SELECT MAX(finished_at) FROM runs WHERE task = 'actors' AND status = 'ok'").fetchone()
    stale = not row[0] or row[0][:10] < (date.today() - timedelta(days=ACTOR_REFRESH_DAYS)).isoformat()
    if not (force or stale):
        return
    run_id = _start_run(conn, "actors")
    try:
        n = actors.refresh(conn)
    except Exception as e:
        _finish_run(conn, run_id, "error", error=repr(e))
        log.warning("actor dictionary refresh failed: %r", e)
        return
    _finish_run(conn, run_id, "ok", n_new=n)
    log.info("actors: %d canonical actors", n)


def extract(conn: sqlite3.Connection, force: bool = False) -> int:
    """Run structured + rule extraction on records whose content changed since last extraction."""
    instances: dict[str, Source] = {}
    where = "" if force else "WHERE extracted_hash IS NULL OR extracted_hash != content_hash"
    rows = conn.execute(f"SELECT * FROM source_records {where}").fetchall()
    for i, row in enumerate(rows, 1):
        if row["source"] not in REGISTRY:
            continue
        src = instances.setdefault(row["source"], REGISTRY[row["source"]]())
        rec = db.row_to_record(row)
        facts = src.extract(rec)
        if src.narrative or src.is_news:
            text = "\n".join(filter(None, [rec.title, rec.body]))
            rule_facts = rules.extract(text, rec.org_name)
            if src.is_news:
                # News is full of figures that aren't this breach's cost (market prices, fines in
                # other cases, seizures); the LLM reads costs in context, the regex can't.
                rule_facts = [f for f in rule_facts if f.field != "cost_usd"]
            facts += rule_facts
            facts += [Fact("threat_actor", name, "rule", 0.45, "mentioned", snippet)
                      for name, snippet in actors.find_mentions(text, db.DB_PATH)]
        for f in facts:
            if f.field == "threat_actor":
                f.value = actors.canonicalize(f.value, db.DB_PATH)
        db.replace_facts(conn, row["id"], facts, ("structured", "rule"))
        conn.execute("UPDATE source_records SET extracted_hash = content_hash WHERE id = ?", (row["id"],))
        if i % 1000 == 0:
            conn.commit()
            log.info("extract: %d/%d", i, len(rows))
    conn.commit()
    return len(rows)


def refresh_cves(conn: sqlite3.Connection) -> int:
    cves = {r[0].upper() for r in conn.execute("SELECT DISTINCT value FROM facts WHERE field = 'cve'")}
    return cve.refresh(conn, cves)


def update(conn: sqlite3.Connection, only: list[str] | None = None, full: bool = False,
           llm: bool = True, llm_budget: int | None = None) -> None:
    """The scheduled job: refresh everything incrementally and rebuild incidents."""
    from .resolve import resolve

    refresh_actors(conn)
    failures = []
    for name, cls in REGISTRY.items():
        if only and name not in only:
            continue
        if name in config.DISABLED_SOURCES and not only:
            log.info("%s: disabled in breachcomber.toml", name)
            continue
        src = cls()
        if reason := src.available():
            log.info("%s: skipped (%s)", name, reason)
            continue
        try:
            ingest(conn, src, full=full)
        except Exception as e:  # one broken source shouldn't block the others
            failures.append(name)
            log.error("%s: ingest failed: %r", name, e)
    log.info("extract: %d records", extract(conn))
    log.info("cve intel: %d fetched", refresh_cves(conn))
    try:  # CVE-level zero-day vs n-day panel; independent of the breach data
        from . import vulns

        log.info("vulns: %d exploited CVEs classified", vulns.refresh(conn))
    except Exception as e:
        failures.append("vulns")
        log.error("vulns: refresh failed: %r", e)
    if _due(conn, "context", hours=20):  # supply-chain corroborating series (git fetch of OpenSSF): daily
        run_id = _start_run(conn, "context")
        try:
            from . import supplychain

            log.info("context: %s", supplychain.refresh_context(conn))
            try:  # UK base rates (ICO reports by incident type)
                from . import ukcontext

                log.info("context: ico quarters %d", ukcontext.refresh(conn))
            except Exception as e:
                log.warning("context: ICO base rates failed: %r", e)
            _finish_run(conn, run_id, "ok")
        except Exception as e:
            _finish_run(conn, run_id, "error", error=repr(e))
            failures.append("context")
            log.error("context: refresh failed: %r", e)
    if llm:
        from .enrich import llm as llm_mod

        if reason := llm_mod.unavailable():
            log.info("llm: skipped (%s)", reason)
        else:
            log.info("llm: %d records", llm_mod.run(conn, budget=llm_budget or config.LLM_RECORDS_PER_UPDATE))
        from .enrich import linking

        try:  # leak-site claims <-> official notices that names alone don't match
            linking.run(conn, budget=config.LLM_RECORDS_PER_UPDATE)
        except Exception as e:
            log.error("linking failed: %r", e)
    log.info("resolve: %d incidents", resolve(conn))
    if failures:
        raise RuntimeError(f"sources failed: {', '.join(failures)}")
