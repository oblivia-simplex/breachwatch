from breachcomber.sources.sec_8k import SEC8K, company_name, document_text, parse_hit, sector_from_sic, windows

HIT = {
    "_id": "0001193125-24-012345:d123456d8k.htm",
    "_source": {"ciks": ["0000320193"], "display_names": ["Acme Corp  (ACME)  (CIK 0000320193)"],
                "file_date": "2024-02-01", "form": "8-K", "adsh": "0001193125-24-012345",
                "items": ["1.05", "9.01"], "biz_states": ["WA"], "sics": ["7372"]},
}


def test_parse_hit():
    rec = parse_hit(HIT, "1.05")
    assert rec.source_key == "0001193125-24-012345"
    assert rec.org_name == "Acme Corp"
    assert rec.reported_date == "2024-02-01"
    assert rec.url == "https://www.sec.gov/Archives/edgar/data/320193/000119312524012345/0001193125-24-012345-index.htm"
    assert rec.payload["document"].endswith("/000119312524012345/d123456d8k.htm")
    assert parse_hit(HIT, "8.01") is None
    facts = {(f.field, f.value) for f in SEC8K().extract(rec)}
    assert facts == {("country", "US"), ("sector", "technology")}


def test_document_text_extracts_item():
    html = ("<html><body><p>Cover page</p><p>Item&nbsp;1.05 Material Cybersecurity Incidents.</p>"
            "<p>On January 5 we detected unauthorized access.</p><p>Item 9.01 Exhibits</p><p>SIGNATURES</p></body></html>")
    text = document_text(html, "1.05")
    assert text.startswith("Item 1.05")
    assert "unauthorized access" in text and "Exhibits" not in text and "Cover" not in text


def test_helpers():
    assert company_name("Foo Holdings, Inc.  (FOO, FOO-PA)  (CIK 0000000001)") == "Foo Holdings, Inc."
    assert sector_from_sic("8062") == "healthcare" and sector_from_sic("6021") == "finance"
    w = list(windows("2024-01-01", "2024-07-01"))
    assert w[0] == ("2024-01-01", "2024-03-30") and w[-1][1] == "2024-07-01"
    assert SEC8K().available() is None or "BREACHCOMBER_CONTACT" in SEC8K().available()
