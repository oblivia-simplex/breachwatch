CREATE TABLE actor_aliases (
    alias_key TEXT PRIMARY KEY,
    canonical TEXT NOT NULL REFERENCES actors (canonical) ON DELETE CASCADE
);
CREATE TABLE actor_attribution (
    actor TEXT NOT NULL,              -- canonical actor name
    country TEXT,                     -- ISO 3166-1 alpha-2, NULL if the claim names none
    state_link TEXT,                  -- taxonomy.STATE_LINK slug or NULL
    scope TEXT NOT NULL DEFAULT 'group', -- group | individual (a charged member's nationality) | affiliate
    attributor TEXT NOT NULL,
    attributor_country TEXT,          -- ISO alpha-2, "INT" for intergovernmental
    attributor_type TEXT,             -- government | intergovernmental | vendor | researcher | media | community
    language TEXT,
    date TEXT,
    basis TEXT,
    source_url TEXT,
    quote TEXT,
    origin TEXT NOT NULL              -- "reference" | "misp"
);
CREATE TABLE actors (
    canonical TEXT PRIMARY KEY,
    kind TEXT,                    -- ransomware | apt | crime | hacktivist
    country TEXT,
    aliases TEXT NOT NULL DEFAULT '[]',
    description TEXT,
    sources TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE context_series (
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
CREATE TABLE cve_intel (
    cve TEXT PRIMARY KEY,
    published TEXT,               -- NVD publication date
    first_exploited TEXT,         -- earliest exploitation evidence date (VulnCheck KEV)
    kev_date_added TEXT,
    ransomware_use TEXT,
    vendor TEXT,
    product TEXT,
    fetched_at TEXT NOT NULL
);
CREATE TABLE facts (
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
CREATE TABLE incidents (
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
    attack_type TEXT,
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
, initial_access_basis TEXT, third_party TEXT, third_party_basis TEXT, campaign TEXT, ai_autonomy TEXT, actor_country TEXT, state_link TEXT, state_basis TEXT, attribution_basis TEXT, ai_roles TEXT NOT NULL DEFAULT '[]', ai_tools TEXT NOT NULL DEFAULT '[]', attributors TEXT NOT NULL DEFAULT '[]', attribution_contested INTEGER NOT NULL DEFAULT 0, exploit_timing_basis TEXT);
CREATE TABLE llm_usage (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    model TEXT NOT NULL,
    purpose TEXT,
    calls INTEGER NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL
);
CREATE TABLE record_links (
    leak_record_id INTEGER NOT NULL,
    notice_record_id INTEGER NOT NULL,
    verdict TEXT NOT NULL,            -- yes | no | unsure
    reason TEXT,
    model TEXT NOT NULL,
    judged_at TEXT NOT NULL,
    PRIMARY KEY (leak_record_id, notice_record_id)
);
CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    task TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT,
    n_new INTEGER,
    n_updated INTEGER,
    error TEXT
);
CREATE TABLE source_records (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_key TEXT NOT NULL,
    url TEXT,
    org_name TEXT,
    org_domain TEXT,
    event_date TEXT,
    reported_date TEXT,
    title TEXT,
    body TEXT,
    payload TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    extracted_hash TEXT,          -- content_hash at last fact extraction
    llm_hash TEXT,                -- content_hash at last LLM extraction
    incident_id TEXT, event_precision TEXT NOT NULL DEFAULT 'day',
    UNIQUE (source, source_key)
);
CREATE TABLE vuln_cves (
    cve TEXT PRIMARY KEY,
    published TEXT,               -- CVE List V5 datePublished
    catalogs TEXT NOT NULL,       -- JSON list: cisa, vulncheck, p0
    kev_date_added TEXT,          -- earliest KEV listing (either catalog)
    first_evidence TEXT,          -- earliest public exploitation evidence (incl. KEV listing dates)
    first_xdb TEXT,               -- earliest public exploit (VulnCheck XDB)
    p0_patched TEXT,
    ransomware INTEGER NOT NULL DEFAULT 0,
    vendor TEXT,
    product TEXT,
    timing TEXT,                  -- zero_day | n_day | NULL (unknown)
    basis TEXT,                   -- p0 | evidence_before_publication | evidence_after_publication | NULL
    days_to_exploit INTEGER,      -- first_evidence - published (n-days)
    days_to_xdb INTEGER,          -- first_xdb - published
    year INTEGER NOT NULL         -- first-evidence year, else listing / patch year
);
CREATE TABLE vuln_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE vuln_published (
    cve TEXT PRIMARY KEY,
    published TEXT,               -- NULL when the record is missing or rejected
    fetched_at TEXT NOT NULL
);
CREATE INDEX actor_attribution_actor ON actor_attribution (actor);
CREATE INDEX facts_record ON facts (source_record_id);
CREATE INDEX incidents_date ON incidents (reported_date);
CREATE INDEX source_records_incident ON source_records (incident_id);
CREATE INDEX source_records_reported ON source_records (reported_date);
