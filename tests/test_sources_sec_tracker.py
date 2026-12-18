from breachcomber.sources.sec_tracker import SECTracker, parse

CSV = """﻿file_date,form,company,sic,business_state,accession_number,filing_index_url
2023-12-18,8-K,V F CORP,2320,CO,0000950123-23-011228,https://www.sec.gov/Archives/x-index.htm
2019-01-01,8-K,OLD CO,7372,CA,0000000000-19-000001,https://www.sec.gov/Archives/y-index.htm
2024-02-01,8-K/A,Foreign Ltd,7372,X0,0000000000-24-000002,https://www.sec.gov/Archives/z-index.htm
"""


def test_parse_filters_by_date_and_keys_by_accession():
    recs = list(parse(CSV, "2020-01-01"))
    assert [r.source_key for r in recs] == ["0000950123-23-011228", "0000000000-24-000002"]
    assert recs[0].org_name == "V F CORP" and recs[0].reported_date == "2023-12-18"
    assert "8-K/A" in recs[1].title


def test_extract_country_only_for_us_states():
    src = SECTracker()
    us, foreign = list(parse(CSV, "2020-01-01"))
    assert ("country", "US") in {(f.field, f.value) for f in src.extract(us)}
    assert "country" not in {f.field for f in src.extract(foreign)}
