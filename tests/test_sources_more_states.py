"""Massachusetts, Maryland, New Hampshire, South Carolina and the manual-download states."""

import io
import json
import logging
import zipfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from breachcomber.sources import ma_ocabr, manual_files, md_ag, me_ag, nh_doj, or_doj, sc_dca, tx_ag

FIX = Path(__file__).parent / "fixtures" / "state_portals"
LETTER = ("We are writing to tell you about a data security incident. An unauthorized party accessed our "
          "network between May 27, 2026 and May 31, 2026. We notified twelve (12) New Hampshire residents.")


def fixture(name):
    return (FIX / name).read_text(encoding="utf-8")


def facts(src, rec):
    return {(f.field, f.value, f.qualifier) for f in src.extract(rec)}


def response(text="", content=b"", data=None):
    return SimpleNamespace(text=text, content=content, json=lambda: data)


# --- Massachusetts -----------------------------------------------------------------

def test_massachusetts_report_2024_layout():
    rows = {r["breach_number"]: r for r in ma_ocabr.parse_report(fixture("ma_ocabr_2025.txt"))}
    assert sorted(rows) == ["2025-1", "2025-1000", "2025-2", "2025-28", "2025-29", "2025-30"]  # Withdrawn skipped
    phs = rows["2025-29"]  # name wrapped over three lines
    assert phs["name"] == "Pediatric Home Respiratory Services, LLC d/b/a Pediatric Home Service (“PHS”)"
    assert (phs["type"], phs["ma_residents"], phs["reported"]) == ("Health Care", 1, "2025-01-07")
    assert phs["exposed"] == ["ssn", "medical"]
    assert rows["2025-1000"]["name"] == "Tynan & Iannone"  # breach number split over two lines
    assert rows["2025-1"]["exposed"] == ["financial_account", "payment_card"]


def test_massachusetts_report_2023_layout():
    rows = ma_ocabr.parse_report(fixture("ma_ocabr_2023.txt"))
    assert [(r["breach_number"], r["name"], r["type"], r["reported"]) for r in rows] == [
        ("28815", "The Village Bank", "Electronic", "2023-01-03"),
        ("28816", "Adams Street Partners LLC", "Electronic", "2022-12-30"),
        ("28817", "City Enterprises LLC", "Electronic", "2022-12-30"),
    ]
    assert rows[0]["exposed"] == ["payment_card"]  # four flags: SSN, account, licence, card


REPORT_2021 = """18488 1/2/2021 Anchor General Insurance 
Agency, Inc.
Electronic Yes 2 Yes Yes
18481 1/4/2021 Kingswood Oxford School Electronic 40 Yes Yes
18486 1/4/2021 Worcester Community Action 
Council, Inc
Electronic Yes 9 Yes Yes Yes Yes
"""


def test_massachusetts_report_2019_2022_layout():
    rows = ma_ocabr.parse_report(REPORT_2021)
    assert [(r["name"], r["reported"], r["ma_residents"], r["type"]) for r in rows] == [
        ("Anchor General Insurance Agency, Inc.", "2021-01-02", 2, "Electronic"),
        ("Kingswood Oxford School", "2021-01-04", 40, "Electronic"),
        ("Worcester Community Action Council, Inc", "2021-01-04", 9, "Electronic"),  # four Yes cells: still old
    ]
    assert all(r["exposed"] == [] for r in rows)  # blank "No" cells: flags can't be placed


def test_massachusetts_fetch(monkeypatch):
    listing = ('<a href="https://www.mass.gov/doc/data-breach-report-2025/download">2025</a>'
               '<a href="https://www.mass.gov/doc/data-breach-report-2023/download">2023</a>')
    assert ma_ocabr.report_links(listing) == {2025: "https://www.mass.gov/doc/data-breach-report-2025/download",
                                              2023: "https://www.mass.gov/doc/data-breach-report-2023/download"}
    fetched = []

    def get(url, **kw):
        fetched.append(url)
        return response(text=listing, content=url.encode())

    monkeypatch.setattr(ma_ocabr.http, "get", get)
    monkeypatch.setattr(ma_ocabr, "report_text", lambda data: fixture("ma_ocabr_2025.txt"))
    src = ma_ocabr.MassachusettsOCABR()
    recs = list(src.fetch("2025-01-07"))
    assert all("2023" not in u for u in fetched)  # years before the cutoff aren't downloaded
    assert [r.source_key for r in recs] == ["2025-28", "2025-29", "2025-30", "2025-1000"]
    exc = next(r for r in recs if r.source_key == "2025-30")
    assert exc.org_name == "Excelsior Orthopaedics, LLP" and exc.reported_date == "2025-01-07"
    f = facts(src, exc)
    assert ("records_affected", "248", "US-MA") in f and ("sector", "healthcare", "") in f
    assert {v for k, v, _ in f if k == "data_type"} == {"government_id", "health", "financial", "payment_card"}


# --- Maryland ----------------------------------------------------------------------

def test_maryland(monkeypatch):
    data = json.loads(fixture("md_ag_2024.json"))

    def get(url, **kw):
        if "Notices-2024" in url:
            assert kw["headers"]["Accept"].startswith("application/json")
            return response(data=data)
        req = httpx.Request("GET", url)
        raise httpx.HTTPStatusError("404", request=req, response=httpx.Response(404, request=req))

    monkeypatch.setattr(md_ag.http, "get", get)
    src = md_ag.MarylandAG()
    recs = list(src.fetch("2024-01-01"))
    assert [r.org_name for r in recs] == ["U.S. Drug Mart", "Micro Merchant Systems, Inc.", "Barrick Gold Corporation"]
    assert len({r.source_key for r in recs}) == 3  # first two share one letter (ITU-374102.pdf)
    barrick = recs[2]
    assert barrick.url == "https://oag.maryland.gov/resources-info/SBN%20Documents/2024/ITU-374104.pdf"
    assert barrick.reported_date == "2024-01-03" and "MOVEit" in barrick.body
    f = facts(src, barrick)
    assert ("attack_type", "ransomware", "") in f and ("records_affected", "2", "US-MD") in f
    assert ("data_type", "government_id", "") in f
    assert ("data_type", "health", "") in facts(src, recs[0])  # "prescribing information"
    assert list(src.fetch("2024-02-01")) == []


# --- New Hampshire -----------------------------------------------------------------

def test_new_hampshire_page():
    rows = nh_doj.parse_page(json.loads(fixture("nh_doj_api.json")))
    assert [(r["name"], r["posted"]) for r in rows] == [
        ("J&J Tax Free Corp.", "2026-12-09"), ("Catholic Charities of Philadelphia", "2026-12-09"),
        ("Gaytan & Leevan, LLP", "2026-12-09")]
    assert rows[0]["letter_url"] == "https://mm.nh.gov/files/uploads/doj/remote-docs/j-j-tax-free-20261209.pdf"
    assert rows[2]["letter_url"].endswith(".pdf")  # taken from the list HTML when the file field is missing


@pytest.mark.parametrize("text,want", [
    ("affected eight (8) New Hampshire residents", 8),
    ("including 64 New Hampshire residents.", 64),
    ("approximately 1,204 NH residents", 1204),
    ("Concord, NH 03301 Dear New Hampshire Consumer Protection Bureau", None),  # the AG's address
    ("no count here", None),
])
def test_new_hampshire_residents(text, want):
    got = nh_doj.nh_residents(text)
    assert (got[0] if got else None) == want


def test_new_hampshire_fetch(monkeypatch):
    data = json.loads(fixture("nh_doj_api.json"))
    calls = []

    def get(url, **kw):
        calls.append(kw["params"]["page"])
        return response(data=data)

    monkeypatch.setattr(nh_doj.http, "get", get)
    monkeypatch.setattr(nh_doj, "letter_text", lambda url, cache, min_interval=2.0: LETTER)
    src = nh_doj.NewHampshireDOJ()
    recs = list(src.fetch("2026-01-01"))
    assert calls == [1] and len(recs) == 3
    r = recs[0]
    assert (r.source_key, r.reported_date, r.event_date) == ("74686", "2026-12-09", "2026-05-27")
    assert ("records_affected", "12", "US-NH") in facts(src, r)
    assert list(src.fetch("2026-12-10")) == []


# --- South Carolina ----------------------------------------------------------------

def test_south_carolina(monkeypatch):
    monkeypatch.setattr(sc_dca.http, "get", lambda url, **kw: response(text=fixture("sc_dca.html")))
    monkeypatch.setattr(sc_dca, "letter_text", lambda url, cache, min_interval=2.0: LETTER)
    rows = sc_dca.parse(fixture("sc_dca.html"))
    assert rows[2]["name"] == "Nelson Mullins Riley & Scarborough LLP" and rows[2]["sc_affected"] == 2757
    src = sc_dca.SouthCarolinaDCA()
    recs = list(src.fetch("2023-01-01"))
    assert [r.org_name for r in recs] == ["Voya Financial Advisors, Inc.", "Seabrook Island Club",
                                          "Nelson Mullins Riley & Scarborough LLP"]  # 2022 row before cutoff
    assert recs[0].url.startswith("https://consumer.sc.gov/sites/consumer/files/")
    assert recs[0].event_date == "2026-05-27"
    assert ("records_affected", "1340", "US-SC") in facts(src, recs[0])


# --- manual downloads ----------------------------------------------------------------

TX_HTML = """<html><body><table>
<tr><th>Entity or Individual Name</th><th>Entity or Individual Address</th><th>Entity or Individual City</th>
<th>Entity or Individual State</th><th>Type(s) of Information Affected</th><th>Number of Texans Affected</th>
<th>Notice Provided to Consumers (Y/N)</th><th>Method(s) of Notice to Consumers</th>
<th>Date Published at OAG Website</th></tr>
<tr><td>Acme Dental, PLLC</td><td>1 Main St</td><td>Austin</td><td>TX</td>
<td>Name; Social Security Number; Medical Information</td><td>1,532</td><td>Y</td><td>U.S. Mail</td>
<td>12/01/2026</td></tr>
<tr><td>Old Co</td><td></td><td></td><td></td><td>Name</td><td>300</td><td>Y</td><td>Email</td><td>03/01/2019</td></tr>
</table></body></html>"""


def _xlsx(rows: list[list[str]]) -> bytes:
    """A minimal workbook with inline strings, as an export would give."""
    def cell(ref, v):
        return f'<c r="{ref}" t="inlineStr"><is><t>{v}</t></is></c>'
    body = "".join(f'<row r="{i + 1}">' + "".join(cell(f"{chr(65 + j)}{i + 1}", v) for j, v in enumerate(r)) + "</row>"
                   for i, r in enumerate(rows))
    sheet = ('<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             f"<sheetData>{body}</sheetData></worksheet>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


@pytest.fixture
def manual(monkeypatch, tmp_path):
    monkeypatch.setattr(manual_files, "MANUAL_DIR", tmp_path)
    return tmp_path


def test_manual_empty_is_quiet(manual, caplog):
    caplog.set_level(logging.DEBUG)
    for src in (tx_ag.TexasAG(), me_ag.MaineAG(), or_doj.OregonDOJ()):
        assert src.available() is None
        assert list(src.fetch(None)) == []
    (manual / "tx_ag").mkdir()
    assert list(tx_ag.TexasAG().fetch(None)) == []
    assert not caplog.records


def test_manual_texas_html(manual):
    d = manual / "tx_ag"
    d.mkdir()
    (d / "tx_ag-2026-12-18.html").write_text(TX_HTML)
    (d / "tx_ag-2026-11-01.html").write_text(TX_HTML)  # an older download repeating the same rows
    (d / "notes.txt").write_text("ignored")
    src = tx_ag.TexasAG()
    recs = list(src.fetch("2026-12-15"))  # `since` is ignored for local files; START_DATE still applies
    assert len(recs) == 1
    r = recs[0]
    assert (r.org_name, r.reported_date, r.event_date) == ("Acme Dental, PLLC", "2026-12-01", None)
    assert r.title == "Acme Dental, PLLC notified Texas residents of a breach"
    assert r.payload["city"] == "Austin" and r.payload["entity_state"] == "TX"
    f = facts(src, r)
    assert ("records_affected", "1532", "US-TX") in f
    assert {v for k, v, _ in f if k == "data_type"} == {"government_id", "health"}


def test_manual_csv_and_xlsx(manual):
    d = manual / "or_doj"
    d.mkdir()
    (d / "a.csv").write_text("Organization Name,Date of Breach,Date Reported,Oregonians Affected\n"
                             "Beta Corp,2026-10-02,2026-11-20,410\nGamma LLC,11/30/2026,10/01/2026,\n")
    (d / "b.xlsx").write_bytes(_xlsx([["Breach list"], ["Organization", "Reported Date", "Breach Date"],
                                      ["Delta Inc", "46000", "December 1, 2025"]]))
    recs = {r.org_name: r for r in or_doj.OregonDOJ().fetch(None)}
    assert (recs["Beta Corp"].event_date, recs["Beta Corp"].reported_date) == ("2026-10-02", "2026-11-20")
    assert ("records_affected", "410", "US-OR") in facts(or_doj.OregonDOJ(), recs["Beta Corp"])
    assert recs["Gamma LLC"].event_date is None  # breach after the notice: dropped
    assert recs["Delta Inc"].reported_date == "2025-12-09"  # Excel serial 46000
    assert recs["Delta Inc"].event_date == "2025-12-01"


def test_manual_unrecognised_file_warns(manual, caplog):
    d = manual / "me_ag"
    d.mkdir()
    (d / "wrong.html").write_text("<table><tr><th>Foo</th><th>Bar</th></tr><tr><td>1</td><td>2</td></tr></table>")
    assert list(me_ag.MaineAG().fetch(None)) == []
    assert "no table in wrong.html" in caplog.text


def test_header_alias_priority():
    cols = {"name": ("organization name",), "reported": ("date reported", "date")}
    assert manual_files.header_map(["Date(s) Breach Occurred", "Organization Name", "Date Reported"], cols) == \
        {"name": 1, "reported": 2}
