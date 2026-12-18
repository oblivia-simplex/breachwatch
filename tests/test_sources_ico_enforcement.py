from breachcomber.sources.ico_enforcement import fine_usd, is_security_case, notice_excerpt, parse_meta


def _item(title, desc, meta):
    return {"title": title, "description": desc, "filterItemMetaData": meta}


def test_parse_meta():
    assert parse_meta("27 November 2026, Reprimands, Local government") == ("2026-11-27", "Reprimands", "Local government")
    assert parse_meta("14 October 2026, Reprimands") == ("2026-10-14", "Reprimands", None)


def test_security_filter_skips_marketing_and_children_data_cases():
    assert is_security_case(_item("Capita plc", "fined £14m following a cyber attack", "15 October 2025, Monetary penalties"))
    assert not is_security_case(_item("KRA Ltd", "fined £300,000 for unsolicited texts in breach of PECR",
                                      "20 May 2026, Monetary penalties, Marketing"))
    assert not is_security_case(_item("Energy Prices Direct", "Contravention of Regulations 21 and 24 of the PECR.",
                                      "1 March 2026, Monetary penalties"))
    assert not is_security_case(_item("Reddit, Inc.", "penalty for infringing Articles 5(1)(a), 6, and 8 UK GDPR",
                                      "1 February 2026, Monetary penalties"))


def test_fine_conversion_keeps_gbp_in_evidence():
    usd, note = fine_usd("The ICO has fined Capita plc a combined £14m following a cyber attack", 2025)
    assert usd == round(14_000_000 * 1.32) and "£14,000,000" in note
    assert fine_usd("£1,228,283 penalty issued to LastPass", 2025)[0] == round(1_228_283 * 1.32)
    assert fine_usd("costs of £5,000 were incurred", 2025) is None


def test_notice_excerpt_keeps_head_and_incident_story():
    text = "HEAD " * 1000 + "filler " * 5000 + "Background to the Incident: the threat actor gained initial access" + " x" * 10
    out = notice_excerpt(text, head=100, window=200)
    assert out.startswith("HEAD") and "initial access" in out and len(out) < 400
