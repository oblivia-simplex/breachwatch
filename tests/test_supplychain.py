from breachcomber import db, supplychain
from breachcomber.sources.vcdb import third_party
from breachcomber.supplychain import tag_campaign


def test_campaign_by_cve_ignores_date():
    c = tag_campaign({"CVE-2023-34362"}, [], None)
    assert c and c.name == "MOVEit Transfer (2023)" and c.kind == "third_party_software"


def test_campaign_by_text_needs_window():
    texts = ["Our vendor Blackbaud notified us of a ransomware attack."]
    assert tag_campaign(set(), texts, "2020-09-01").name == "Blackbaud (2020)"
    assert tag_campaign(set(), texts, "2023-09-01") is None


def test_campaign_ambiguous_words_need_context():
    # "Snowflake" and "Cleo" only count next to their platform context.
    assert tag_campaign(set(), ["The snowflake logo was redesigned."], "2024-06-01") is None
    assert tag_campaign(set(), ["Data was stolen from the company's Snowflake account."], "2024-06-01").name \
        == "Snowflake customer tenants (2024)"
    assert tag_campaign(set(), ["Cleopatra Health reported a breach."], "2024-12-01") is None


def test_vcdb_third_party_mapping():
    inc = {"action": {"hacking": {"vector": ["Partner"]}, "malware": {"vector": ["Software update"]}},
           "actor": {"partner": {}}, "victim": {"secondary": {"amount": 12}}}
    kinds = {k for k, _, _ in third_party(inc)}
    assert kinds == {"msp_it_provider", "software_supply_chain", "vendor_breach"}
    assert third_party({"action": {"hacking": {"vector": ["Web application"]}}}) == []


def test_context_series(tmp_path):
    conn = db.connect(tmp_path / "t.db")
    n = supplychain.ossf_malicious_packages(conn, [
        "osv/malicious/npm/left-pad-evil/MAL-2024-1.json",
        "osv/malicious/npm/@scope/pkg/MAL-2025-2.json",
        "osv/malicious/pypi/requestz/MAL-2025-3.json",
        "osv/withdrawn/npm/x/MAL-2025-4.json",
        "README.md",
    ])
    assert n == 3
    rows = {(r["period"], r["breakdown"]): r["value"] for r in conn.execute("SELECT * FROM context_series")}
    assert rows == {("2024", "npm"): 1, ("2025", "npm"): 1, ("2025", "pypi"): 1}
    assert supplychain.reference_figures(conn) > 0
    itrc = dict(conn.execute("SELECT period, value FROM context_series WHERE series = 'itrc_supply_chain_attacks'"))
    assert itrc["2023"] == 242


def test_campaign_text_disclaimer_is_not_membership():
    from breachcomber.supplychain import tag_campaign

    assert tag_campaign(set(), ["Our systems were compromised through the MOVEit Transfer vulnerability."], "2023-06-10")
    assert not tag_campaign(set(), ["This incident is separate from and unrelated to the MOVEit attacks."], "2023-06-10")
