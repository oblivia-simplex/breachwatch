"""Command-line entry point: `breachcomber <command>`."""

import argparse
import logging
import sys

from . import config, db, pipeline


def main(argv=None):
    p = argparse.ArgumentParser(prog="breachcomber", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    up = sub.add_parser("update", help="incremental ingest + extract + resolve (the scheduled job)")
    up.add_argument("--source", action="append", help="only these sources (repeatable)")
    up.add_argument("--full", action="store_true", help="refetch full history instead of since last run")
    up.add_argument("--no-llm", action="store_true")
    up.add_argument("--llm-budget", type=int, default=None,
                    help="max records sent to the LLM per run (default: [llm] records_per_update)")
    sub.add_parser("schedule", help="run `update` forever, every [schedule] update_interval_hours")
    lk = sub.add_parser("link", help="LLM-judge leak-site claims against official notices that names didn't match")
    lk.add_argument("--budget", type=int, default=500, help="max candidate pairs to judge")
    sub.add_parser("config", help="show the effective settings (keys masked)")
    dbp = sub.add_parser("db", help="export/import the database as JSON Lines (snapshot/)")
    dbp.add_argument("action", choices=["export", "import", "init"],
                     help="export: write snapshot/; import: build the database from it; "
                          "init: import only if no database exists yet (container start)")
    dbp.add_argument("--dir", type=str, default=None, help="snapshot directory (default: [paths] snapshot_dir)")

    ex = sub.add_parser("extract", help="re-run structured/rule extraction")
    ex.add_argument("--force", action="store_true", help="re-extract every record, not just changed ones")
    sub.add_parser("resolve", help="rebuild incidents from facts")
    sub.add_parser("actors", help="refresh the threat actor dictionary")
    sub.add_parser("cves", help="fetch VulnCheck intel for CVEs seen in facts")
    sub.add_parser("context", help="refresh supply-chain corroborating series (HHS BA share, OpenSSF, references)")
    sub.add_parser("vulns", help="rebuild the CVE-level zero-day vs n-day table (KEV + Project Zero)")
    lm = sub.add_parser("llm", help="run LLM extraction on narrative records")
    lm.add_argument("--budget", type=int, default=200)
    lm.add_argument("--source", action="append", help="only these sources (repeatable)")
    sv = sub.add_parser("serve", help="run the dashboard web server")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sub.add_parser("status", help="show record/incident counts and last runs")

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)

    if args.cmd == "config":
        for k, v in config.describe():
            print(f"{k:28} {v}")
        return
    if args.cmd == "db":
        from pathlib import Path

        from . import snapshot

        snap = Path(args.dir) if args.dir else config.SNAPSHOT_DIR
        if args.action == "export":
            conn = db.connect()
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            manifest = snapshot.export(conn, snap)
            print(sum(t["rows"] for t in manifest["tables"].values()), "rows exported to", snap)
            return
        if args.action == "init" and config.DB_PATH.exists():
            print("database exists:", config.DB_PATH)
            return
        if not (snap / "manifest.json").exists():
            if args.action == "init":
                print("no snapshot at", snap, "- starting with an empty database")
                return
            sys.exit(f"no snapshot at {snap}")
        print(snapshot.import_(config.DB_PATH, snap), "rows imported")
        from .resolve import resolve

        print(resolve(db.connect()), "incidents rebuilt")
        return
    if args.cmd == "schedule":
        import time

        while True:
            try:
                pipeline.update(db.connect())
            except Exception as e:  # logged; the next round retries
                logging.error("update failed: %r", e)
            time.sleep(config.UPDATE_INTERVAL_HOURS * 3600)

    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("breachcomber.api:app", host=args.host, port=args.port)
        return

    conn = db.connect()
    if args.cmd == "update":
        pipeline.update(conn, only=args.source, full=args.full, llm=not args.no_llm, llm_budget=args.llm_budget)
    elif args.cmd == "extract":
        print(pipeline.extract(conn, force=args.force), "records extracted")
    elif args.cmd == "resolve":
        from .resolve import resolve

        print(resolve(conn), "incidents")
    elif args.cmd == "actors":
        pipeline.refresh_actors(conn, force=True)
    elif args.cmd == "cves":
        print(pipeline.refresh_cves(conn), "CVEs fetched")
    elif args.cmd == "context":
        from . import supplychain

        from . import ukcontext

        print(supplychain.refresh_context(conn), "ico quarters:", ukcontext.refresh(conn))
    elif args.cmd == "vulns":
        from . import vulns

        print(vulns.refresh(conn), "exploited CVEs classified")
    elif args.cmd == "llm":
        from .enrich import llm

        if reason := llm.unavailable():
            sys.exit(f"LLM unavailable: {reason}")
        print(llm.run(conn, budget=args.budget, sources=args.source), "records processed")
    elif args.cmd == "link":
        from .enrich import linking

        print(dict(linking.run(conn, budget=args.budget)), "pairs judged; run `breachcomber resolve` to merge")
    elif args.cmd == "status":
        for source, n in conn.execute("SELECT source, COUNT(*) FROM source_records GROUP BY source"):
            print(f"{source:20} {n:8} records")
        print(f"{'incidents':20} {conn.execute('SELECT COUNT(*) FROM incidents').fetchone()[0]:8}")
        print("\nlast runs:")
        for r in conn.execute("""SELECT task, status, finished_at, n_new FROM runs
                                 WHERE id IN (SELECT MAX(id) FROM runs GROUP BY task) ORDER BY task"""):
            print(f"  {r['task']:28} {r['status'] or 'running':8} {r['finished_at'] or '':26} new={r['n_new']}")


if __name__ == "__main__":
    main()
