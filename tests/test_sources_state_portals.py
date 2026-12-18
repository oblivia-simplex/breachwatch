from pathlib import Path
from types import SimpleNamespace

import pytest

from breachcomber.sources import de_ag, ia_ag, in_ag, mt_doj, notice_letters, vt_ag

FIX = Path(__file__).parent / "fixtures" / "state_portals"


def html(name):
    return (FIX / name).read_text(encoding="utf-8")


def facts(src, rec):
    return {(f.field, f.value, f.qualifier) for f in src.extract(rec)}


@pytest.fixture
def offline(monkeypatch):
    """Serve fixture pages for listing URLs and a fixed letter for every notice."""
    pages = {}
    letter = ("We are writing to tell you about a data security incident. Our vendor's MOVEit Transfer "
              "server was accessed by an unauthorized party between May 27, 2023 and May 31, 2023.")

    def get(url, **kw):
        page = kw.get("params", {}).get("page")
        return SimpleNamespace(text=pages[url] if page is None else "<html></html>", content=b"")

    for mod in (mt_doj, de_ag, ia_ag, in_ag, vt_ag):
        monkeypatch.setattr(mod.http, "get", get)
        if hasattr(mod, "letter_text"):
            monkeypatch.setattr(mod, "letter_text", lambda url, cache, min_interval=2.0: letter)
    return pages


# --- shared helpers ---------------------------------------------------------------

@pytest.mark.parametrize("text,want", [
    ("6/1/2023", "2023-06-01"), ("1-4-2023", "2023-01-04"), ("8-13--2026", "2026-08-13"),
    ("02/11/20205", None), ("undetermined", None), ("", None), ("2/30/2023", None), ("3/4/23", "2023-03-04"),
])
def test_mdy(text, want):
    assert notice_letters.mdy(text) == want


@pytest.mark.parametrize("text,want", [
    ("02/14/2025 – 05/13/2025", ("2025-02-14", "2025-05-13", "day")),
    ("Ransomware detected February 16, 2023", ("2023-02-16", "2023-02-16", "day")),
    ("Late June 2023", ("2023-06-01", "2023-06-01", "month")),
    ("November 2021 – August 2022", ("2021-11-01", "2022-08-01", "month")),
    ("Not provided", (None, None, "day")),
])
def test_date_span(text, want):
    assert notice_letters.date_span(text) == want


def test_window_from_letter():
    text = "On June 1, 2023 we learned that files were taken between May 27, 2023 and May 31, 2023 from MOVEit."
    start, end, quote = notice_letters.window_from_letter(text, "2023-08-01")
    assert (start, end) == ("2023-05-27", "2023-05-31")
    assert "between May 27, 2023 and May 31, 2023" in quote
    assert notice_letters.window_from_letter(text, "2023-05-30") is None  # window can't end after the notice
    assert notice_letters.window_from_letter("between 1/5/2024 and 1/2/2024", None) is None  # out of order
    assert notice_letters.window_from_letter("we spoke with 3 people", None) is None
    mailing = "2. Number of Iowa Residents Notified Between July 14, 2023 and July 19, 2023, the bank notified 500"
    assert notice_letters.window_from_letter(mailing, "2023-08-01") is None


def test_sector_labels():
    assert notice_letters.sector("Health Care") == "healthcare"
    assert notice_letters.sector("Heath Care") == "healthcare"
    assert notice_letters.sector("Not-For-Profit") == "nonprofit"
    assert notice_letters.sector("Insurance") == "finance"
    assert notice_letters.sector("Skilled Trades") == "construction_real_estate"
    assert notice_letters.sector("Other Commercial") is None


def test_letter_text_caches_and_tolerates_missing(monkeypatch, tmp_path):
    import httpx

    monkeypatch.setattr(notice_letters, "CACHE_DIR", tmp_path)
    calls = []

    def get(url, **kw):
        calls.append(url)
        if url.endswith("gone"):
            req = httpx.Request("GET", url)
            raise httpx.HTTPStatusError("404", request=req, response=httpx.Response(404, request=req))
        return SimpleNamespace(headers={"content-type": "text/html"}, content=b"<p>x</p>",
                               text="<html><body><p>Notice   of\xa0data breach</p></body></html>")

    monkeypatch.setattr(notice_letters.http, "get", get)
    assert notice_letters.letter_text("https://x/letter", "t") == "Notice of data breach"
    assert notice_letters.letter_text("https://x/letter", "t") == "Notice of data breach"
    assert notice_letters.letter_text("https://x/gone", "t") == ""
    assert notice_letters.letter_text("https://x/gone", "t") == ""
    assert calls == ["https://x/letter", "https://x/gone"]  # both cached after one request


# --- Montana --------------------------------------------------------------------

def test_montana(offline):
    offline[mt_doj.URL] = html("mt_doj.html")
    rows = mt_doj.parse(html("mt_doj.html"))
    assert rows[0]["name"] == "Premise Health Holding Corp."
    assert (rows[0]["start"], rows[0]["reported"], rows[0]["montanans_affected"]) == ("2026-09-18", "2026-11-06", 13541)
    recs = list(mt_doj.MontanaDOJ().fetch(None))
    assert len(recs) == 4  # the "Equifax Settlement FAQ" row has no reported date and is skipped
    r = recs[0]
    assert r.source_key == "63420"
    assert (r.event_date, r.reported_date, r.event_precision) == ("2026-09-18", "2026-11-06", "day")
    assert r.url.endswith(".pdf") and "MOVEit" in r.body
    assert ("records_affected", "13541", "US-MT") in facts(mt_doj.MontanaDOJ(), r)
    approx = next(x for x in recs if "approx" in x.payload["start_raw"])
    assert approx.event_date == "2020-04-01"
    blank = next(x for x in recs if not x.payload["start_raw"])
    assert blank.event_date is None
    assert list(mt_doj.MontanaDOJ().fetch("2026-11-01")) == recs[:1]


# --- Delaware -------------------------------------------------------------------

def test_delaware(offline):
    offline[de_ag.URL] = html("de_ag.html")
    rows = {r["name"]: r for r in de_ag.parse(html("de_ag.html"))}
    assert "SouthEast Series of Lockton Companies, LLC." in rows
    assert rows["SouthEast Series of Lockton Companies, LLC."]["follow_up"]
    assert rows["Harvard Pilgrim Healthcare"]["reported"] is None  # "...2023 notices:" prefix stripped; no date
    core = next(r for n, r in rows.items() if n.startswith("Corebridge"))
    assert "MOVEit" in core["note"] and "[" not in core["name"]
    assert core["reported"] is None  # "Corebridge and PBI anticipate..." is not a date
    assert (rows["HCA Healthcare"]["start"], rows["HCA Healthcare"]["precision"]) == ("2023-06-01", "month")
    assert rows["HCA Healthcare"]["reported"] == "2023-07-10"

    recs = {r.org_name: r for r in de_ag.DelawareAG().fetch(None)}
    aad = recs["Anne Arundel Dermatology"]
    assert (aad.event_date, aad.reported_date) == ("2025-02-14", "2025-07-11")
    assert ("records_affected", "8002", "US-DE") in facts(de_ag.DelawareAG(), aad)
    assert "Date(s) of breach: 02/14/2025" in aad.body
    assert "Harvard Pilgrim Healthcare" not in recs and "Ernst & Young, LLP" not in recs  # no reported date
    assert recs["HCA Healthcare"].event_precision == "month"
    planet = recs["Planet Home Lending, LLC"]  # aside moved from the name into the body
    assert "Citrix Systems, Inc., vulnerability" in planet.body and planet.reported_date == "2024-01-25"


# --- Indiana --------------------------------------------------------------------

REPORT_NUMBERED = """Row\xa0NO. Matter:\xa0Name Notific\xa0Sent Breach\xa0Occ IN\xa0Affected Total\xa0Affected
1 1st\xa0Source\xa0Bank 7/14/2023 6/1/2023 351762 450000
2 Abelson\xa0Taylor\xa0Group 7/17/2023 1 49
3 Aetna\xa0Life\xa0Insurance\xa0Company 9/1/2023 5/29/2023 12208
4 ADRA\xa0International 9/24/2023 5/1/2037 14 1737
1\xa0of\xa035"""
REPORT_PLAIN = """Matter:\xa0Name Notification\xa0Sent Breach\xa0Occurred IN\xa0Affected Total\xa0Affected
1919\xa0Investment\xa0Counsel\xa0LLC 10/16/2020 9/21/2020 31 10141"""


def test_indiana_report_rows():
    rows = in_ag.parse_report(REPORT_NUMBERED)
    assert [r["name"] for r in rows] == ["1st Source Bank", "Abelson Taylor Group", "Aetna Life Insurance Company",
                                         "ADRA International"]
    bank, abelson, aetna, adra = rows
    assert (bank["notified"], bank["breach"], bank["indiana_affected"], bank["total_affected"]) == \
        ("2023-07-14", "2023-06-01", 351762, 450000)
    assert (abelson["notified"], abelson["breach"]) == ("2023-07-17", None)
    assert adra["breach"] is None  # 2037 typo dropped
    (plain,) = in_ag.parse_report(REPORT_PLAIN)
    assert plain["name"] == "1919 Investment Counsel LLC"  # no row column: leading digits are the name


def test_indiana_single_count_is_dropped():
    aetna = in_ag.parse_report(REPORT_NUMBERED)[2]
    # One number with no column positions: Indiana or total? Neither is claimed.
    assert aetna["indiana_affected"] is None
    assert aetna["total_affected"] is None


def test_indiana_links_and_facts(offline, monkeypatch):
    offline[in_ag.LISTING] = ('<a href="/attorneygeneral/x/files/D-BYear-to-Date-Report-2023.pdf">2023</a> |&nbsp;'
                              '<a href="/attorneygeneral/x/files/DB-Year-to-Date-Reportdec-2024.pdf"> 2024&nbsp;</a>')
    assert sorted(in_ag.report_links(offline[in_ag.LISTING])) == [2023, 2024]
    offline["https://www.in.gov/attorneygeneral/x/files/D-BYear-to-Date-Report-2023.pdf"] = ""
    offline["https://www.in.gov/attorneygeneral/x/files/DB-Year-to-Date-Reportdec-2024.pdf"] = ""
    monkeypatch.setattr(in_ag, "pdf_text", lambda data: REPORT_NUMBERED)
    recs = list(in_ag.IndianaAG().fetch(None))
    bank = recs[0]
    assert (bank.event_date, bank.reported_date) == ("2023-06-01", "2023-07-14")
    f = facts(in_ag.IndianaAG(), bank)
    assert ("records_affected", "351762", "US-IN") in f and ("records_affected", "450000", "global") in f
    assert len({r.source_key for r in recs}) == 4  # same rows in both reports collapse onto one key each


# --- Iowa -----------------------------------------------------------------------

def test_iowa(offline):
    pages = ia_ag.year_pages(html("ia_ag_index.html"))
    assert sorted(pages) == [2024, 2025, 2026]
    offline[ia_ag.LISTING] = html("ia_ag_index.html")
    for url in pages.values():
        offline[url] = html("ia_ag_2023.html")
    rows = ia_ag.parse_year(html("ia_ag_2023.html"))
    chs = rows[1]
    assert chs["name"] == "Community Health Systems, Inc. (CHSPSC, LLC)"
    assert chs["reported"] == "2023-03-08" and len(chs["letters"]) == 3
    recs = list(ia_ag.IowaAG().fetch("2020-01-01"))
    r = next(x for x in recs if x.org_name.startswith("Community Health"))
    assert r.event_date is None  # this notice (March 2023) predates the letter's May 2023 window
    assert ("sector", "healthcare", "") in facts(ia_ag.IowaAG(), r)
    assert r.body.count("MOVEit") == 3  # initial notice + two supplements


# --- Vermont --------------------------------------------------------------------

def test_vermont(offline):
    page = html("vt_ag.html")
    table = vt_ag.parse_table(page)
    assert [(r["name"], r["reported"], r["vermonters_affected"]) for r in table] == [
        ("Connected Credit Union", "2026-04-17", 8), ("May Trucking Company", "2026-08-13", 1)]
    docs = vt_ag.parse_documents(page)
    assert [(d["name"], d["reported"]) for d in docs] == [
        ("Buena Vista Management Services, LLC", "2026-04-10"),
        ("David Evans Enterprises, Inc.", "2026-04-10"),
        ("University of Southern California", "2022-09-30"),
        (None, None),  # "20226-04-08 ..." typo: skipped
    ]
    assert vt_ag.max_page(page) == 49


def test_vermont_fetch(offline, monkeypatch, tmp_path):
    monkeypatch.setattr(vt_ag, "CACHE_DIR", tmp_path)
    offline[vt_ag.LISTING] = html("vt_ag.html")
    for d in vt_ag.parse_documents(html("vt_ag.html")):
        offline[vt_ag.SITE + d["path"]] = '<a href="/sites/ago/files/documents/x.pdf">x.pdf</a>'
    recs = list(vt_ag.VermontAG().fetch("2023-01-01"))
    assert [r.org_name for r in recs] == ["Connected Credit Union", "May Trucking Company",
                                          "Buena Vista Management Services, LLC", "David Evans Enterprises, Inc."]
    table_rec, letter_rec = recs[0], recs[2]
    assert ("records_affected", "8", "US-VT") in facts(vt_ag.VermontAG(), table_rec)
    assert ("sector", "finance", "") in facts(vt_ag.VermontAG(), table_rec)
    assert letter_rec.payload["letter_url"] == vt_ag.SITE + "/sites/ago/files/documents/x.pdf"
    assert letter_rec.event_date == "2023-05-27" and "MOVEit" in letter_rec.body
    assert (tmp_path / "vt_ag" / "documents.jsonl").exists()
