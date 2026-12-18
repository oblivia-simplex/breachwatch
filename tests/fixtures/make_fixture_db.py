"""Build a small, realistic-looking fixture database for API tests and UI development.

All organizations and incidents are fictional. Usage:
    uv run python tests/fixtures/make_fixture_db.py [path]   (default: data/fixture.db)
"""

import json
import random
import sys
from datetime import date, timedelta
from pathlib import Path

from breachcomber import db

ORGS = [
    ("Northwind Health Partners", "northwindhealth.example", "US", "healthcare"),
    ("Contoso Credit Union", "contosocu.example", "US", "finance"),
    ("Fabrikam Logistics", "fabrikam.example", "DE", "transportation"),
    ("Tailspin Schools District 9", "tailspin-sd9.example", "US", "education"),
    ("Litware Software", "litware.example", "GB", "technology"),
    ("Adatum Municipal Services", "adatum.gov.example", "CA", "government"),
    ("Proseware Retail", "proseware.example", "FR", "retail"),
    ("Wingtip Energy", "wingtip-energy.example", "AU", "energy"),
    ("Woodgrove Bank", "woodgrove.example", "SG", "finance"),
    ("Coho Manufacturing", "coho-mfg.example", "JP", "manufacturing"),
    ("Alpine Telecom", "alpinetel.example", "CH", "telecom"),
    ("Blue Yonder Hotels", "blueyonder-hotels.example", "ES", "hospitality"),
    ("Trey Research Labs", "treyresearch.example", "US", "healthcare"),
    ("Humongous Insurance", "humongous.example", "US", "finance"),
    ("Margie's Travel", "margiestravel.example", "BR", "transportation"),
    ("Lucerne Publishing", "lucernepub.example", "IT", "media"),
    ("Graphic Design Institute", "gdi.example", "IN", "education"),
    ("Southridge Video", "southridge.example", "KR", "media"),
    ("Fourth Coffee", "fourthcoffee.example", "NL", "retail"),
    ("Relecloud Hosting", "relecloud.example", "US", "technology"),
]
ACTORS = ["LockBit", "ALPHV", "Cl0p", "Akira", "Play", "Scattered Spider", "APT29", "BlackBasta", "ShinyHunters"]
ACCESS = ["phishing", "vuln_exploit", "stolen_credentials", "misconfiguration", "supply_chain",
          "insider", "physical", "brute_force", None, None, None]
ATTACK = ["ransomware", "data_extortion", "data_theft", "accidental_exposure", None]
SOURCES = ["ransomware_live", "hibp", "ca_ag", "wa_ag", "hhs_ocr", "news:therecord", "vcdb"]
CVES = ["CVE-2023-34362", "CVE-2023-4966", "CVE-2024-3400", "CVE-2023-20198", "CVE-2025-0282"]


def build(path: Path, n: int = 60, seed: int = 7) -> Path:
    rng = random.Random(seed)
    path.unlink(missing_ok=True)
    conn = db.connect(path)
    start = date(2020, 1, 1)
    span = (date(2026, 12, 1) - start).days
    ts = "2026-12-15T00:00:00+00:00"

    for i in range(n):
        name, domain, country, sector = ORGS[i % len(ORGS)]
        if i >= len(ORGS):
            name = f"{name} ({2020 + i % 7})"
        event = start + timedelta(days=rng.randrange(span))
        reported = min(event + timedelta(days=rng.randrange(5, 200)), date(2026, 12, 14))
        access = rng.choice(ACCESS)
        attack = rng.choice(ATTACK)
        actors = rng.sample(ACTORS, rng.choice([0, 0, 1, 1, 2]))
        cves = [rng.choice(CVES)] if access == "vuln_exploit" and rng.random() < 0.8 else []
        timing = rng.choice(["zero_day", "n_day", "n_day", None]) if access == "vuln_exploit" else None
        ai = rng.choices(["none_reported", "suspected", "confirmed"], [0.85, 0.1, 0.05])[0]
        records = rng.choice([None, rng.randrange(100, 5_000), rng.randrange(10_000, 3_000_000)])
        scope = None if records is None else rng.choice(["global", "global", "US-WA", "US-ME"])
        cost = rng.choice([None, None, None, rng.randrange(1, 90) * 1e6])
        sources = rng.sample(SOURCES, rng.randrange(1, 4))
        if i % 9 == 0:
            country, sector = None, None  # some unknowns
        incident_id = f"bw-fixture{i:03d}"
        conn.execute(
            """INSERT INTO incidents (id, org_name, org_key, org_domain, event_date, reported_date, country,
                   sector, initial_access, initial_access_confidence, initial_access_basis, attack_type, cves, exploit_timing,
                   ai_involvement, threat_actors, records_affected, records_scope, cost_usd, cost_kind,
                   data_types, sources, source_count, summary, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (incident_id, name, name.lower(), domain, event.isoformat(), reported.isoformat(), country,
             sector, access, rng.choice([0.6, 0.8, 0.95]) if access else None, "reported" if access else None, attack, json.dumps(cves),
             timing, ai, json.dumps(actors), records, scope, cost,
             rng.choice(["reported", "ransom_demand", "fine"]) if cost else None,
             json.dumps(rng.sample(["names", "ssn", "email", "medical", "financial"], 2)),
             json.dumps(sources), len(sources),
             f"Fictional fixture incident affecting {name}.", ts),
        )
        for j, src in enumerate(sources):
            cur = conn.execute(
                """INSERT INTO source_records (source, source_key, url, org_name, org_domain, event_date,
                       reported_date, title, body, payload, content_hash, first_seen, last_seen, incident_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (src, f"{incident_id}-{j}", f"https://{domain}/notice/{j}", name, domain, event.isoformat(),
                 reported.isoformat(), f"{name} discloses security incident", "fixture body",
                 "{}", f"h{i}{j}", ts, ts, incident_id),
            )
            rid = cur.lastrowid
            facts = []
            if access:
                facts.append(("initial_access", access, "", "rule" if j else "structured", 0.8,
                              f"...attackers gained access via {access.replace('_', ' ')}..."))
            for a in actors:
                facts.append(("threat_actor", a, "", "structured", 0.9, None))
            if records:
                facts.append(("records_affected", str(records), scope, "structured", 0.9, None))
            if country:
                facts.append(("country", country, "", "structured", 0.9, None))
            for c in cves:
                facts.append(("cve", c, "", "rule", 0.95, f"exploited {c}"))
            if ai != "none_reported":
                facts.append(("ai_involvement", ai, "", "llm", 0.6, "attackers used an AI agent to ..."))
            conn.executemany(
                """INSERT INTO facts (source_record_id, field, value, qualifier, method, confidence, evidence)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                [(rid, *f) for f in facts],
            )

    conn.executemany(
        "INSERT INTO actors (canonical, kind, country, aliases, description, sources) VALUES (?, ?, ?, ?, ?, ?)",
        [("LockBit", "ransomware", "RU", '["LockBit 3.0", "lockbit3"]', "RaaS operation", '["ransomware_live"]'),
         ("Scattered Spider", "crime", None, '["UNC3944", "Octo Tempest"]', "Social-engineering crew", '["misp"]'),
         ("APT29", "apt", "RU", '["Cozy Bear", "Midnight Blizzard"]', "Russian SVR-linked group", '["misp"]')],
    )
    conn.executemany(
        "INSERT INTO runs (task, started_at, finished_at, status, n_new, n_updated) VALUES (?, ?, ?, ?, ?, ?)",
        [("ingest:hibp", "2026-12-15T01:00:00+00:00", "2026-12-15T01:01:00+00:00", "ok", 2, 0),
         ("ingest:ransomware_live", "2026-12-15T01:02:00+00:00", "2026-12-15T01:05:00+00:00", "ok", 31, 4),
         ("ingest:ca_ag", "2026-12-15T01:06:00+00:00", None, "error", 0, 0)],
    )
    conn.commit()
    conn.close()
    return path


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/fixture.db")
    print(build(out))
