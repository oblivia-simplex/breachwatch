"""Database export/import as plain JSON Lines, for committing to git without LFS.

`breachcomber db export` writes every table except the ones `resolve` rebuilds
(incidents, actor_attribution) to snapshot/<table>/part-NNNN.jsonl, one row per
line in rowid order, plus the schema and a manifest. Rows are chunked by fixed
rowid ranges, so new rows land in the last part and git stores small diffs.

`breachcomber db import` (or `db init` on a fresh install) recreates the schema,
loads the rows and rebuilds incidents. The LLM spend ledger travels with the
data, so spend caps stay accurate on the new machine.
"""

import json
import logging
import os
import shutil
import sqlite3
from pathlib import Path

log = logging.getLogger("breachcomber.snapshot")

# Rebuilt from the rest by `resolve`; exporting them would only add churn.
DERIVED = {"incidents", "actor_attribution"}
# Rows per part file. source_records carries article and letter text (up to ~30 KB a row).
ROWS_PER_PART = {"source_records": 1000}
DEFAULT_ROWS_PER_PART = 50_000


def _tables(conn) -> list[str]:
    return [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            if r[0] not in DERIVED]


def export(conn: sqlite3.Connection, out: Path) -> dict:
    """Write the snapshot to `out` (replacing what's there). Returns the manifest."""
    tmp = out.with_name(out.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    schema = [r[0] + ";" for r in conn.execute(
        "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
        "ORDER BY type = 'index', name")]
    (tmp / "schema.sql").write_text("\n".join(schema) + "\n")
    manifest = {"tables": {}}
    for table in _tables(conn):
        cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')]
        per_part = ROWS_PER_PART.get(table, DEFAULT_ROWS_PER_PART)
        (tmp / table).mkdir()
        files: dict[int, object] = {}
        n = 0
        for row in conn.execute(f'SELECT rowid, * FROM "{table}" ORDER BY rowid'):
            part = row[0] // per_part
            fh = files.get(part)
            if fh is None:
                fh = files[part] = (tmp / table / f"part-{part:04d}.jsonl").open("w", encoding="utf-8")
            fh.write(json.dumps(dict(zip(cols, row[1:])), ensure_ascii=False, separators=(",", ":")) + "\n")
            n += 1
        for fh in files.values():
            fh.close()
        manifest["tables"][table] = {"rows": n, "columns": cols, "parts": len(files)}
        log.info("export: %s %d rows in %d parts", table, n, len(files))
    (tmp / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    shutil.rmtree(out, ignore_errors=True)
    tmp.rename(out)
    return manifest


def import_(db_path: Path, src: Path) -> int:
    """Build a new database at `db_path` from the snapshot in `src`. Returns rows loaded."""
    if db_path.exists():
        raise FileExistsError(f"{db_path} exists; move it aside first")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if not os.access(db_path.parent, os.W_OK):
        raise PermissionError(f"{db_path.parent} isn't writable by uid {os.getuid()}; "
                              f"on the host: chown -R {os.getuid()}:{os.getgid()} <data dir>")
    tmp = db_path.with_name(db_path.name + ".importing")
    tmp.unlink(missing_ok=True)
    conn = sqlite3.connect(tmp)
    conn.executescript((src / "schema.sql").read_text())
    manifest = json.loads((src / "manifest.json").read_text())
    total = 0
    for table, info in manifest["tables"].items():
        cols = info["columns"]
        sql = f'INSERT INTO "{table}" ({",".join(chr(34) + c + chr(34) for c in cols)}) VALUES ({",".join("?" * len(cols))})'
        for part in sorted((src / table).glob("part-*.jsonl")):
            with part.open(encoding="utf-8") as fh:
                rows = [tuple(json.loads(line).get(c) for c in cols) for line in fh]
            conn.executemany(sql, rows)
            total += len(rows)
        log.info("import: %s %d rows", table, info["rows"])
    conn.commit()
    conn.close()
    tmp.rename(db_path)
    return total
