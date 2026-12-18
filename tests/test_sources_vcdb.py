from breachcomber.sources.vcdb import VCDB, attack_type, initial_access, sector_from_naics, to_record

INC = {
    "incident_id": "ABC", "plus": {"master_id": "ABC", "event_chain": [{"summary": "Phished an employee"}]},
    "summary": "Acme was breached.", "reference": "https://example.com/a; https://example.com/b",
    "timeline": {"incident": {"year": 2024, "month": 3}},
    "victim": {"victim_id": "Acme Corp", "country": ["US", "Unknown"], "industry": "517311"},
    "action": {"social": {"variety": ["Phishing"], "vector": ["Email"]},
               "hacking": {"variety": ["Backdoor"], "vector": ["Unknown"], "cve": "CVE-2023-34362; CVE-2023-35036"},
               "malware": {"variety": ["Ransomware"], "vector": ["Direct install"]}},
    "actor": {"external": {"name": ["Akira", "Unknown"]}},
    "attribute": {"confidentiality": {"data_total": 1200, "data": [{"variety": "Personal"}, {"variety": "Unknown"}]}},
    "impact": {"overall_amount": 2500000, "iso_currency_code": "USD"},
}


def test_record_fields():
    rec = to_record(INC)
    assert rec.org_name == "Acme Corp"
    assert rec.event_date == "2024-03-01"
    assert rec.url == "https://example.com/a"
    assert "Phished an employee" in rec.body


def test_mappings():
    assert [a[0] for a in initial_access(INC)] == ["phishing"]  # Backdoor is post-access, ignored
    assert attack_type(INC) == ("ransomware", 0.85)
    facts = {(f.field, f.value) for f in VCDB().extract(to_record(INC))}
    assert {("cve", "CVE-2023-34362"), ("cve", "CVE-2023-35036"), ("threat_actor", "Akira"),
            ("country", "US"), ("sector", "telecom"), ("records_affected", "1200"),
            ("data_type", "personal"), ("cost_usd", "2500000.0")} <= facts
    assert ("threat_actor", "Unknown") not in facts


def test_error_only_is_accidental_misconfiguration():
    inc = {"action": {"error": {"variety": ["Misconfiguration"]}}, "actor": {"internal": {}}}
    assert attack_type(inc)[0] == "accidental_exposure"
    assert [a[0] for a in initial_access(inc)] == ["misconfiguration"]


def test_naics():
    assert sector_from_naics("622110") == "healthcare"
    assert sector_from_naics("541512") == "technology"
    assert sector_from_naics("541110") == "legal_professional"
    assert sector_from_naics(None) is None
