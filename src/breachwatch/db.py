"""SQLite storage.

Three layers:
  source_records  raw items exactly as each source published them
  facts           normalized claims extracted from a source record, with provenance
  incidents       resolved view: source records clustered into one breach,
                  facts reconciled into one value per field (rebuilt by `resolve`)
"""

import hashlib
import json
import sqlite3
from datetime import UTC, datetime

from .config import DB_PATH
from .models import Fact, RawRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS source_records (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_key TEXT NOT NULL,
    url TEXT,
    org_name TEXT,
    org_domain TEXT,
    event_date TEXT,
    event_precision TEXT NOT NULL DEFAULT 'day',
    reported_date TEXT,
    title TEXT,
    body TEXT,
    payload TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    extracted_hash TEXT,          -- content_hash at last fact extraction
    llm_hash TEXT,                -- content_hash at last LLM extraction
    incident_id TEXT,
    UNIQUE (source, source_key)
);
CREATE INDEX IF NOT EXISTS source_records_incident ON source_records (incident_id);
CREATE INDEX IF NOT EXISTS source_records_reported ON source_records (reported_date);

CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY,
    source_record_id INTEGER NOT NULL REFERENCES source_records (id) ON DELETE CASCADE,
    field TEXT NOT NULL,
    value TEXT NOT NULL,
    qualifier TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    confidence REAL NOT NULL,
    evidence TEXT,
    UNIQUE (source_record_id, field, value, qualifier, method)
);
CREATE INDEX IF NOT EXISTS facts_record ON facts (source_record_id);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    org_name TEXT NOT NULL,
    org_key TEXT NOT NULL,
    org_domain TEXT,
    event_date TEXT,
    reported_date TEXT,
    country TEXT,
    sector TEXT,
    initial_access TEXT,
    initial_access_confidence REAL,
    initial_access_basis TEXT,    -- reported | inferred
    attack_type TEXT,
    third_party TEXT,             -- taxonomy.THIRD_PARTY slug
    third_party_basis TEXT,       -- reported | inferred
    campaign TEXT,                -- supplychain.CAMPAIGNS name
    ai_autonomy TEXT,             -- taxonomy.AI_AUTONOMY slug (AI-involved incidents only)
    ai_roles TEXT NOT NULL DEFAULT '[]',
    ai_tools TEXT NOT NULL DEFAULT '[]',
    actor_country TEXT,           -- ISO country the attackers are attributed to
    state_link TEXT,              -- taxonomy.STATE_LINK slug
    state_basis TEXT,             -- official | multiple | single (support for a state link)
    attribution_basis TEXT,       -- incident | actor
    attribution_contested INTEGER NOT NULL DEFAULT 0,
    attributors TEXT NOT NULL DEFAULT '[]',
    exploit_timing_basis TEXT,    -- cve_dates | dated (campaign window) | campaign (wave preceded any fix)
    cves TEXT NOT NULL DEFAULT '[]',
    exploit_timing TEXT,
    ai_involvement TEXT NOT NULL DEFAULT 'none_reported',
    threat_actors TEXT NOT NULL DEFAULT '[]',
    records_affected INTEGER,
    records_scope TEXT,
    cost_usd REAL,
    cost_kind TEXT,
    data_types TEXT NOT NULL DEFAULT '[]',
    sources TEXT NOT NULL DEFAULT '[]',
    source_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_date ON incidents (reported_date);

CREATE TABLE IF NOT EXISTS actors (
    canonical TEXT PRIMARY KEY,
    kind TEXT,                    -- ransomware | apt | crime | hacktivist
    country TEXT,
    aliases TEXT NOT NULL DEFAULT '[]',
    description TEXT,
    sources TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS actor_aliases (
    alias_key TEXT PRIMARY KEY,
    canonical TEXT NOT NULL REFERENCES actors (canonical) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cve_intel (
    cve TEXT PRIMARY KEY,
    published TEXT,               -- NVD publication date
    first_exploited TEXT,         -- earliest exploitation evidence date (VulnCheck KEV)
    kev_date_added TEXT,
    ransomware_use TEXT,
    vendor TEXT,
    product TEXT,
    fetched_at TEXT NOT NULL
);

-- Corroborating time series that aren't incidents (published figures, registry counts).
CREATE TABLE IF NOT EXISTS context_series (
    series TEXT NOT NULL,
    period TEXT NOT NULL,
    value REAL NOT NULL,
    unit TEXT,
    breakdown TEXT NOT NULL DEFAULT '',
    source TEXT,
    url TEXT,
    note TEXT,
    PRIMARY KEY (series, period, breakdown)
);

CREATE TABLE IF NOT EXISTS llm_usage (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    model TEXT NOT NULL,
    purpose TEXT,
    calls INTEGER NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    task TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT,
    n_new INTEGER,
    n_updated INTEGER,
    error TEXT
);
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def connect_readonly(path=DB_PATH) -> sqlite3.Connection:
    """For the web API: the internet-facing process can read, never write."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def connect(path=DB_PATH) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    # The scheduled job, the web server and ad-hoc commands share this file: wait for
    # another writer's lock instead of failing.
    conn = sqlite3.connect(path, timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after a database was created."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(source_records)")}
    if "event_precision" not in cols:
        conn.execute("ALTER TABLE source_records ADD COLUMN event_precision TEXT NOT NULL DEFAULT 'day'")
    incident_cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)")}
    for col in ("initial_access_basis", "third_party", "third_party_basis", "campaign", "ai_autonomy",
                "actor_country", "state_link", "state_basis", "attribution_basis", "exploit_timing_basis"):
        if col not in incident_cols:
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {col} TEXT")
    for col in ("ai_roles", "ai_tools", "attributors"):
        if col not in incident_cols:
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {col} TEXT NOT NULL DEFAULT '[]'")
    if "attribution_contested" not in incident_cols:
        conn.execute("ALTER TABLE incidents ADD COLUMN attribution_contested INTEGER NOT NULL DEFAULT 0")


def _hash(rec: RawRecord) -> str:
    blob = json.dumps(rec.payload, sort_keys=True, default=str) + (rec.body or "")
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def upsert_record(conn: sqlite3.Connection, source: str, rec: RawRecord) -> str:
    """Insert or update a source record. Returns "new", "updated" or "unchanged"."""
    h = _hash(rec)
    ts = now()
    row = conn.execute(
        "SELECT id, content_hash FROM source_records WHERE source = ? AND source_key = ?",
        (source, rec.source_key),
    ).fetchone()
    values = (
        rec.url, rec.org_name, rec.org_domain, rec.event_date, rec.event_precision, rec.reported_date,
        rec.title, rec.body, json.dumps(rec.payload, default=str), h,
    )
    if row is None:
        conn.execute(
            """INSERT INTO source_records (url, org_name, org_domain, event_date, event_precision, reported_date,
                   title, body, payload, content_hash, source, source_key, first_seen, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (*values, source, rec.source_key, ts, ts),
        )
        return "new"
    if row["content_hash"] == h:
        conn.execute("UPDATE source_records SET last_seen = ? WHERE id = ?", (ts, row["id"]))
        return "unchanged"
    conn.execute(
        """UPDATE source_records SET url = ?, org_name = ?, org_domain = ?, event_date = ?,
               event_precision = ?, reported_date = ?, title = ?, body = ?, payload = ?, content_hash = ?, last_seen = ?
           WHERE id = ?""",
        (*values, ts, row["id"]),
    )
    return "updated"


def replace_facts(conn: sqlite3.Connection, record_id: int, facts: list[Fact], methods: tuple[str, ...]) -> None:
    """Replace this record's facts produced by `methods` (other methods' facts are kept)."""
    conn.execute(
        f"DELETE FROM facts WHERE source_record_id = ? AND method IN ({','.join('?' * len(methods))})",
        (record_id, *methods),
    )
    conn.executemany(
        """INSERT OR IGNORE INTO facts (source_record_id, field, value, qualifier, method, confidence, evidence)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        [(record_id, f.field, f.value, f.qualifier, f.method, f.confidence, f.evidence) for f in facts],
    )


def row_to_record(row: sqlite3.Row) -> RawRecord:
    return RawRecord(
        source_key=row["source_key"],
        payload=json.loads(row["payload"]),
        org_name=row["org_name"],
        org_domain=row["org_domain"],
        event_date=row["event_date"],
        event_precision=row["event_precision"],
        reported_date=row["reported_date"],
        url=row["url"],
        title=row["title"],
        body=row["body"],
    )
