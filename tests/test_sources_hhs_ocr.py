from breachcomber.sources.hhs_ocr import HHSOCR, parse_csv

HEADER = '"javax.faces.component.UIPanel@1","State","Covered Entity Type","Individuals Affected","Breach Submission Date","Type of Breach","Location of Breached Information","javax.faces.component.UIPanel@2","Web Description"\n'


def facts(rec):
    return {(f.field, f.value, f.qualifier) for f in HHSOCR().extract(rec)}


def test_parse_and_merge_same_day_filings():
    text = HEADER + (
        '"Acme Health ","CA","Business Associate","1000","11/18/2026","Hacking/IT Incident","Email","Yes","first"\n'
        '"Acme Health","CA","Business Associate","2500","11/18/2026","Hacking/IT Incident","Email","Yes","second"\n'
        '"Other Clinic","NY","Healthcare Provider","600","01/02/2025","Theft","Laptop","No",""\n'
    )
    recs = list(parse_csv(text, "archive"))
    assert len(recs) == 2
    acme = recs[0]
    assert acme.org_name == "Acme Health"
    assert acme.reported_date == "2026-11-18"
    assert acme.payload["individuals_affected"] == "3500"
    assert len(acme.payload["filings"]) == 2
    assert acme.body == "first\n\nsecond"
    assert ("records_affected", "3500", "global") in facts(acme)
    assert ("initial_access", "phishing", "inferred") in facts(acme)
    assert ("initial_access", "supply_chain", "inferred") in facts(acme)
    assert ("third_party", "vendor_breach", "") in facts(acme)
    assert ("initial_access", "physical", "") in facts(recs[1])


def test_key_is_stable_across_tables():
    row = '"Acme","CA","Health Plan","700","03/04/2025","Unauthorized Access/Disclosure","Paper/Films","No",""\n'
    (a,) = parse_csv(HEADER + row, "open")
    (b,) = parse_csv(HEADER + row, "archive")
    assert a.source_key == b.source_key
    assert not any(f[0] == "initial_access" for f in facts(a))  # too mixed to map
