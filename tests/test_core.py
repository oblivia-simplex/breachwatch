from datetime import date

import pytest

from breachcomber.enrich import rules
from breachcomber.enrich.actors import alias_key
from breachcomber.enrich.cve import exploit_timing, latest_possible
from breachcomber.normalize import country_code, country_from_domain, domain_of, org_key, parse_number
from breachcomber.resolve import cluster


@pytest.mark.parametrize("name,key", [
    ("Acme Corp.", "acme"),
    ("ACME, Inc.", "acme"),
    ("The Acme Group LLC", "acme"),
    ("acme.com", "acme"),
    ("2428392, Inc. dba FYE", "2428392"),
    ("State of Alberta [UPDATE]", "state of alberta"),
    ("Smith & Sons Ltd", "smith and sons"),
])
def test_org_key(name, key):
    assert org_key(name) == key


def test_domain_and_country():
    assert domain_of("https://www.shop.acme.co.uk/") == "acme.co.uk"
    assert domain_of("Acme Corp") is None
    assert country_from_domain("ggumim.co.kr") == "KR"
    assert country_from_domain("acme.com") is None
    assert country_code("United Kingdom") == "GB"
    assert country_code("usa") == "US"


@pytest.mark.parametrize("text,value", [
    ("1,234", 1234), ("2.5 million", 2_500_000), ("3.1M", 3_100_000), ("1.2bn", 1_200_000_000), ("1.234.567", 1234567),
])
def test_parse_number(text, value):
    assert parse_number(text) == pytest.approx(value)


def _facts(text, field):
    return {(f.value, f.qualifier) for f in rules.extract(text) if f.field == field}


def test_rules_initial_access():
    assert ("phishing", "") in _facts("Attackers gained access after an employee fell for a phishing email.",
                                      "initial_access")
    assert ("misconfiguration", "") in _facts("The data sat in an unsecured Elasticsearch database.", "initial_access")
    assert ("vuln_exploit", "") in _facts("The gang exploited CVE-2023-34362 in MOVEit Transfer.", "initial_access")
    assert _facts("We sell gardening tools.", "initial_access") == set()


def test_rules_cve_records_cost():
    text = ("Hackers exploited CVE-2023-34362. The breach affected 2.5 million customers. "
            "The company said the incident cost $12 million in expenses. Attackers demanded a $5M ransom.")
    assert ("CVE-2023-34362", "") in _facts(text, "cve")
    assert ("2500000", "global") in _facts(text, "records_affected")
    costs = _facts(text, "cost_usd")
    assert ("12000000", "reported") in costs
    assert ("5000000", "ransom_demand") in costs


def test_rules_ai_needs_attack_context():
    assert _facts("The company is investing in AI products this year.", "ai_involvement") == set()
    assert ("suspected", "") in _facts("Researchers said the attackers used an AI agent to automate the intrusion.",
                                       "ai_involvement")


def test_rules_ai_headline_scores_higher():
    facts = [f for f in rules.extract("Bell Canada says 'agentic' hacker stole enterprise customer data\nBody text.")
             if f.field == "ai_involvement"]
    assert facts and facts[0].confidence >= 0.5


@pytest.mark.parametrize("title", ["DoorDash Says Customer Data Exposed by AI-Enabled Cyberattack",
                                   "Inside an AI Attack Against a US Retailer"])
def test_rules_ai_attack_phrases(title):
    assert ("suspected", "") in _facts(title + "\nBody.", "ai_involvement")


def test_rules_ignore_years_as_counts():
    assert _facts("In 2023 users were affected by the breach.", "records_affected") == set()


def test_alias_key():
    assert alias_key("LockBit 3.0") == alias_key("lockbit3.0")
    assert alias_key("Akira Ransomware") == "akira"
    assert alias_key("Cl0p ransomware group") == alias_key("Cl0p")


def _rec(name, d, domain=None, source="x"):
    return {"org_name": name, "org_domain": domain, "event_date": d, "reported_date": None,
            "first_seen": "2026-01-01T00:00:00", "source": source}


def test_cluster_links_by_name_and_domain_within_window():
    recs = [
        _rec("Acme Inc.", "2024-01-10"),           # 0
        _rec("ACME Corp", "2024-05-01"),           # 1 same key, within window
        _rec("acme.com", "2024-02-01", "acme.com"),  # 2 same key via domain
        _rec("Acme", "2026-01-01"),                # 3 far later: separate incident
        _rec("Other Co", "2024-01-10"),            # 4
    ]
    groups = sorted(sorted(g) for g in cluster(recs))
    assert groups == [[0, 1, 2], [3], [4]]


def test_cluster_shared_domain_needs_similar_names():
    recs = [
        _rec("Fairfield City Council", "2025-10-29", "nsw.gov.au"),
        _rec("NSW Rural Fire Service", "2025-11-26", "nsw.gov.au"),
        _rec("rfs.nsw.gov.au", "2025-12-01", "nsw.gov.au"),
    ]
    groups = sorted(sorted(g) for g in cluster(recs))
    assert [0] in groups


def _intel(published, first_exploited=None):
    return {"published": published, "first_exploited": first_exploited}


def test_exploit_timing():
    # Victim hit before the CVE was public.
    assert exploit_timing([_intel("2023-06-02")], "2023-05-28") == "zero_day"
    # Zero-day campaign, victim hit around disclosure.
    assert exploit_timing([_intel("2023-06-02", "2023-06-01")], "2023-06-05") == "zero_day"
    # Same CVE, victim hit a year later: n-day.
    assert exploit_timing([_intel("2023-06-02", "2023-06-01")], "2024-06-01") == "n_day"
    assert exploit_timing([_intel("2021-01-01", "2021-03-01")], None) == "n_day"
    assert exploit_timing([], "2024-01-01") is None


def test_latest_possible_dates():
    assert latest_possible("2023-06-01", "month") == "2023-06-30"
    assert latest_possible("2023-12-01", "month") == "2023-12-31"
    assert latest_possible("2023-01-01", "year") == "2023-12-31"
    assert latest_possible("2023-06-07", "day") == "2023-06-07"


def test_year_only_date_does_not_make_zero_day():
    # Known only as "2024"; CVE published in March, no pre-publication exploitation: not a zero-day.
    assert exploit_timing([_intel("2024-03-10", "2024-04-01")], latest_possible("2024-01-01", "year")) == "n_day"


@pytest.mark.parametrize("text,kind", [
    ("Our vendor, Acme Billing, experienced a ransomware attack that exposed patient data.", "vendor_breach"),
    ("We were notified by our business associate that an unauthorized party accessed its systems.", "vendor_breach"),
    ("The data was maintained by a third-party vendor that provides mailing services.", "vendor_breach"),
    ("Attackers pushed a trojanized update to customers of the accounting software.", "software_supply_chain"),
    ("Researchers found a malicious npm package that stole credentials.", "software_supply_chain"),
    ("The intruders came in through the company's managed service provider.", "msp_it_provider"),
])
def test_rules_third_party(text, kind):
    assert (kind, "") in _facts(text, "third_party")


@pytest.mark.parametrize("text", [
    "The company sells software to third-party retailers.",
    "Our vendors are committed to security and we review them annually.",
    "The supply of parts was delayed by the storm.",
])
def test_rules_third_party_negatives(text):
    assert _facts(text, "third_party") == set()


def test_structured_count_beats_llm_reread_of_same_record():
    from breachcomber.resolve import _records_affected

    def fact(rec, method, value, qualifier):
        return {"field": "records_affected", "source_record_id": rec, "method": method, "value": str(value),
                "qualifier": qualifier, "confidence": 0.8}

    # VCDB: structured "records" count; the LLM re-read the same text as a people count.
    assert _records_affected([fact(1, "structured", 16_000_000_000, "records"),
                              fact(1, "llm", 16_000_000_000, "global")]) == (16_000_000_000, "records")
    # A news article's total (another record) still beats a state AG's jurisdiction count.
    assert _records_affected([fact(1, "structured", 1_200, "US-WA"),
                              fact(2, "llm", 90_000, "global")]) == (90_000, "global")


def test_cost_rule_ignores_notice_letter_benefits():
    from breachcomber.enrich import rules

    letter = ("We are offering 24 months of credit monitoring. Up to $1,000,000 of identity theft insurance coverage "
              "is included. $1 Million Identity Fraud Loss Reimbursement reimburses you for losses.")
    assert not [f for f in rules.extract(letter) if f.field == "cost_usd"]
    assert [f for f in rules.extract("The attack cost the company $4.5 million in losses.") if f.field == "cost_usd"]


def test_model_text_drops_notice_letter_advice_only():
    from breachcomber.enrich.llm import model_text

    intro = "Dear Customer,\nWe are writing to tell you about an incident. " + "Background. " * 150
    what = "\nWhat Happened? On May 3 an unauthorized party used a phishing email to access an employee account.\n"
    advice = "\nSteps You Can Take To Protect Your Information\nPlace a fraud alert with Equifax, Experian and TransUnion.\n"
    trimmed = model_text("Notice", intro + what + advice)
    assert "phishing email" in trimmed and "Equifax" not in trimmed
    # A wrapped line of prose that starts like a heading is not cut, nor anything before an incident section.
    wrapped = intro + "\nsteps you can take to protect yourself, should you feel it necessary.\n" + what
    assert "phishing email" in model_text("Notice", wrapped)
    advice_first = intro + advice + what
    assert "phishing email" in model_text("Notice", advice_first)


def test_llm_facts_need_their_quote_in_the_text():
    from breachcomber.enrich.llm import grounded
    from breachcomber.models import Fact

    text = "Officials said attackers sent a phishing email to an employee, then moved to the payroll system."
    facts = [
        Fact("initial_access", "phishing", "llm", 0.8, "", "attackers sent a phishing email to an employee"),
        Fact("initial_access", "phishing", "llm", 0.8, "", "attackers sent a “phishing email” ... to the payroll system"),
        Fact("attribution", "KP", "llm", 0.7, "", "the FBI: North Korean hackers were behind the theft"),
        Fact("summary", "anything", "llm", 0.7, "", None),
    ]
    kept = grounded(facts, text)
    assert [f.field for f in kept] == ["initial_access", "initial_access", "summary"]


def test_same_heist_reported_under_other_names_merges():
    from breachcomber.resolve import _merge_same_heist

    recs = [{"id": i, "source": src, "org_name": name, "event_date": None, "reported_date": d, "first_seen": d}
            for i, (src, name, d) in enumerate([("vcdb", "Bybit", "2025-02-21"), ("gdelt", None, "2025-04-07"),
                                               ("gdelt", None, "2021-08-10")])]
    facts = {0: [{"field": "cost_usd", "value": "1500000000", "qualifier": "reported", "method": "structured",
                  "confidence": 0.9, "source_record_id": 0}],
             1: [{"field": "cost_usd", "value": "1460000000", "qualifier": "reported", "method": "llm",
                  "confidence": 0.7, "source_record_id": 1},
                 {"field": "org_name", "value": "ByBit exchange", "method": "llm", "confidence": 0.8,
                  "qualifier": "", "source_record_id": 1}],
             2: [{"field": "cost_usd", "value": "1490000000", "qualifier": "reported", "method": "llm",
                  "confidence": 0.7, "source_record_id": 2},
                 {"field": "org_name", "value": "Poly Network", "method": "llm", "confidence": 0.8,
                  "qualifier": "", "source_record_id": 2}]}
    clusters = [[0], [1], [2]]
    _merge_same_heist(clusters, recs, facts, {"gdelt"})
    assert clusters == [[0, 1], [], [2]]  # same weeks: merged; years apart with another name: kept


def test_link_variants_use_domain_labels():
    from breachcomber.enrich.linking import _variants

    assert "mmtransport" in _variants("mmtransport.com", None)
    assert "smarterp" in _variants("www.smarterp.com", "smarterp.com")
    assert _variants("McLaughlin & Stern", "mclaughlinstern.com") >= {"mclaughlinstern"}


def test_confirmed_links_merge_clusters(monkeypatch):
    from breachcomber import resolve
    from breachcomber.enrich import linking

    monkeypatch.setattr(linking, "confirmed", lambda conn: [(10, 20), (10, 99)])
    records = [{"id": 10}, {"id": 20}, {"id": 30}]
    clusters = [[0], [1], [2]]
    resolve._apply_links(None, clusters, records)
    assert clusters == [[0, 1], [], [2]]  # 10+20 merged; the link to an unknown record is ignored
