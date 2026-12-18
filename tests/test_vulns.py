import sqlite3
from datetime import date

from breachcomber import vulns
from breachcomber.vulns import build_rows, classify, merge

D = date.fromisoformat


def test_classify_p0_is_zero_day_regardless_of_dates():
    assert classify(None, None, True) == ("zero_day", "p0")
    assert classify(D("2024-01-10"), D("2024-06-01"), True) == ("zero_day", "p0")


def test_classify_slack():
    pub = D("2024-01-10")
    assert classify(pub, D("2024-01-05"), False) == ("zero_day", "evidence_before_publication")
    assert classify(pub, D("2024-01-13"), False) == ("zero_day", "evidence_before_publication")  # +3 days slack
    assert classify(pub, D("2024-01-14"), False) == ("n_day", "evidence_after_publication")


def test_classify_missing_dates_unknown():
    assert classify(None, D("2024-01-05"), False) == (None, None)
    assert classify(D("2024-01-10"), None, False) == (None, None)


def test_classify_retroactive_cve():
    # CVE-2019-x published in 2026 with same-day evidence: publication isn't disclosure.
    assert classify(D("2026-11-18"), D("2026-11-18"), False, 2019) == (None, "retroactive_cve")
    # ...but exploitation evidence after the (late) publication is still an n-day.
    assert classify(D("2026-11-18"), D("2026-12-10"), False, 2019) == ("n_day", "evidence_after_publication")


def test_merge_and_build_rows():
    cisa = [{"cveID": "CVE-2024-0001", "dateAdded": "2024-03-01", "knownRansomwareCampaignUse": "Known",
             "vendorProject": "Acme", "product": "VPN"}]
    vulncheck = [{"cve": ["CVE-2024-0001"], "date_added": "2024-02-20", "cisa_date_added": "2024-03-01",
                  "vulncheck_reported_exploitation": [{"date_added": "2024-02-15"}],
                  "vulncheck_xdb": [{"date_added": "2024-02-01"}], "knownRansomwareCampaignUse": "Unknown"},
                 {"cve": ["CVE-2015-1234"], "date_added": "2018-01-01", "vulncheck_reported_exploitation": []}]
    p0 = [{"CVE": "CVE-2024-0002", "Vendor": "Google", "Product": "Chrome", "Date Patched": "2024-05-01"}]
    merged = merge(cisa, vulncheck, p0)
    rows = {r[0]: r for r in build_rows(merged, {"CVE-2024-0001": "2024-01-10", "CVE-2024-0002": "2024-04-30"})}
    assert "CVE-2015-1234" not in rows  # pre-2020 CVE listed before 2020: out of scope
    r = rows["CVE-2024-0001"]
    assert r[4] == "2024-02-15"  # first evidence
    assert r[10:13] == ("n_day", "evidence_after_publication", 36)
    assert r[7] == 1  # ransomware flag from CISA
    assert r[13] == 22  # days to first public exploit
    assert rows["CVE-2024-0002"][10:12] == ("zero_day", "p0")


def test_summary_groups_by_year(tmp_path):
    conn = sqlite3.connect(tmp_path / "v.db")
    conn.row_factory = sqlite3.Row
    conn.executescript(vulns.SCHEMA)
    conn.executemany(f"INSERT INTO vuln_cves VALUES ({','.join('?' * 15)})", [
        ("CVE-2024-1", "2024-01-01", '["cisa"]', None, "2024-01-01", None, None, 0, None, None,
         "zero_day", "evidence_before_publication", None, None, 2024),
        ("CVE-2024-2", "2024-01-01", '["cisa"]', None, "2024-01-31", None, None, 1, None, None,
         "n_day", "evidence_after_publication", 30, None, 2024),
        ("CVE-2024-3", "2024-01-01", '["cisa"]', None, "2024-01-11", None, None, 0, None, None,
         "n_day", "evidence_after_publication", 10, None, 2024),
    ])
    y = vulns.summary(conn)["years"][0]
    assert (y["zero_day"], y["n_day"], y["unknown"]) == (1, 2, 0)
    assert y["median_days_to_exploit"] == 20
    assert y["ransomware_share"] == round(1 / 3, 3)
