from datetime import date
from pathlib import Path
import re

import httpx
import pytest

from breachcomber.sources import REGISTRY, gdelt
from breachcomber.sources.gdelt import Gdelt, Query

FIX = Path(__file__).parent / "fixtures" / "gdelt"
Q = Query("attr:IL", "attribution", '("Predatory Sparrow" OR "Israeli hackers")', "fa", 30, ("IL",))


def _resp(url, status=200, text="", content=None):
    req = httpx.Request("GET", url)
    return httpx.Response(status, request=req, text=text) if content is None else \
        httpx.Response(status, request=req, content=content)


@pytest.fixture
def offline(monkeypatch, tmp_path):
    """GDELT returns the saved ArtList; article hosts serve saved pages; no disk cache."""
    monkeypatch.setattr(gdelt, "CACHE", tmp_path / "gdelt")
    monkeypatch.setattr(gdelt, "_robots", {})
    monkeypatch.setattr(gdelt.config, "GDELT_REQUESTS", 40)  # enough to reach the fixture's quarter
    calls = []
    artlist = (FIX / "artlist.json").read_text()
    pages = {
        "iranpressnews.com": (FIX / "article_fa.html").read_text(),
        "mirror.example": (FIX / "article_fa.html").read_text(),
        "news.gooya.com": (FIX / "article_short.html").read_text(),
    }

    def get(url, params=None, **kw):
        calls.append((url, params))
        host = httpx.URL(url).host.removeprefix("www.")
        if url == gdelt.API:  # the fixture answers the Q4 2023 window; other quarters are empty
            return _resp(url, text=artlist if params["STARTDATETIME"] == "20231001000000" else "{}")
        if url.endswith("/robots.txt"):
            if host == "balatarin.com":
                return _resp(url, text=(FIX / "robots_balatarin.txt").read_text())
            raise httpx.HTTPStatusError("404", request=httpx.Request("GET", url), response=_resp(url, 404))
        return _resp(url, text=pages[host])

    monkeypatch.setattr(gdelt.http, "get", get)
    from breachcomber.sources import news_rss
    monkeypatch.setattr(news_rss.http, "get", get)
    return calls


def test_registered():
    assert REGISTRY["gdelt"] is Gdelt
    assert Gdelt.is_news and Gdelt.narrative


def test_queries_are_reviewable_and_valid():
    keys = [q.key for q in gdelt.QUERIES]
    assert len(set(keys)) == len(keys)
    states = {s for q in gdelt.QUERIES for s in q.states}
    assert {"IL", "US", "GB", "RU", "CN", "IR", "KP", "UA", "IN", "PK", "VN", "TR"} <= states
    attr = [q for q in gdelt.QUERIES if q.group == "attribution"]
    assert len({q.per_quarter for q in attr}) == 1  # same cap for every state group
    assert {q.lang for q in gdelt.QUERIES if q.group == "native"} == {"zh", "ar", "fa", "ru"}
    assert any(q.group == "ai" for q in gdelt.QUERIES)
    for q in gdelt.QUERIES:
        qs = gdelt.query_string(q)
        assert len(qs) <= gdelt.MAX_QUERY_LEN, q.key  # GDELT rejects longer queries
        bare = re.sub(r'"[^"]*"| OR ', " ", q.terms)
        assert not re.search(r"(?<![\w-])\w{1,2}(?![\w-])", bare), q.key  # nor bare 1-2 letter words
    assert "Predatory Sparrow" in gdelt.QUERIES[0].terms


def test_quarters_and_schedule():
    ws = gdelt.quarters(date(2020, 1, 1), date(2026, 12, 16))
    assert len(ws) == 28 and ws == sorted(set(ws))
    assert ws[0] == (date(2020, 1, 1), date(2020, 4, 1)) and ws[-1] == (date(2026, 10, 1), date(2026, 12, 16))
    assert all((e - s).days <= 92 for s, e in ws)
    pairs = gdelt.schedule(gdelt.QUERIES, date(2020, 1, 1), date(2026, 12, 16))
    assert len(pairs) == 28 * len(gdelt.QUERIES) and len(set(pairs)) == len(pairs)
    tier1 = [q for q in gdelt.QUERIES if q.tier == 1]
    first = pairs[:7 * len(tier1)]  # first pass: tier 1 over every year's Q2
    assert {q.tier for q, _, _ in first} == {1} and {s.year for _, s, _ in first} == set(range(2020, 2027))
    assert all(s.month == 4 for _, s, _ in first)
    assert {q.key for q in tier1} >= {"attr:IL", "attr:US-GB", "native-west:fa", "native-west:zh"}


def test_api_backs_off_on_429_caches_and_reads_text_errors(monkeypatch, tmp_path):
    monkeypatch.setattr(gdelt, "CACHE", tmp_path)
    monkeypatch.setattr(gdelt.time, "sleep", lambda s: None)
    answers = [429, 200]

    def get(url, params=None, **kw):
        status = answers.pop(0)
        if status == 429:
            raise httpx.HTTPStatusError("429", request=httpx.Request("GET", url), response=_resp(url, 429))
        return _resp(url, text=(FIX / "artlist.json").read_text())

    monkeypatch.setattr(gdelt.http, "get", get)
    api = gdelt.Api(max_requests=2)
    arts = api.articles(Q, date(2023, 10, 1), date(2024, 1, 1))
    assert len(arts) == 5 and not answers and api.calls == 1
    assert len(list(tmp_path.glob("*.json"))) == 1  # settled window cached
    monkeypatch.setattr(gdelt.http, "get", lambda *a, **k: pytest.fail("should use cache"))
    assert api.articles(Q, date(2023, 10, 1), date(2024, 1, 1)) == arts

    monkeypatch.setattr(gdelt.http, "get", lambda url, **k: _resp(url, text="Your query was too short or too long."))
    assert api.articles(Q, date(2023, 7, 1), date(2023, 10, 1)) == []
    with pytest.raises(gdelt.Budget):
        api.articles(Q, date(2023, 4, 1), date(2023, 7, 1))


def test_dedup_by_url_and_title():
    assert gdelt.url_key("https://www.iranpressnews.com/source/238961.htm?utm_source=x") == \
        gdelt.url_key("http://iranpressnews.com/source/238961.htm")
    assert gdelt.url_key("https://m.site.test/a/amp") == gdelt.url_key("https://site.test/a")
    assert gdelt.url_key("https://www.jdsupra.com:443/legalnews/x") == "jdsupra.com/legalnews/x"
    a = "IranPressNews : ايران پرس نيوز : بنزین ؛ بلايی که گنجشک‌های درنده اسرائیلی بر سر خامنه‌ای آوردند ! "
    b = "Gooya News - بنزین ؛ بلايی که گنجشک‌های درنده اسرائیلی بر سر خامنه‌ای آوردند !"
    assert gdelt.title_key(a) == gdelt.title_key(b)


def test_fetch_end_to_end(offline):
    src = Gdelt(queries=(Q,), resume=False)
    recs = list(src.fetch(None))
    # balatarin: robots.txt disallows; iranpressnews: kept; its non-www twin and the
    # same-title mirror: deduplicated; gooya: paywall-sized body.
    assert [r.url for r in recs] == ["https://www.iranpressnews.com/source/238961.htm"]
    assert src.stats == {"robots": 1, "kept": 1, "no_body": 1, "duplicate": 2}
    r = recs[0]
    assert r.source_key == "gdelt:iranpressnews.com/source/238961.htm"
    assert r.reported_date == "2023-12-18"
    assert r.payload["lang"] == "fa" and r.payload["query"] == "attr:IL"
    assert r.payload["query_group"] == "attribution" and r.payload["query_states"] == ["IL"]
    assert r.payload["sourcecountry"] == "Iran" and r.payload["domain"] == "iranpressnews.com"
    assert "گنجشک" in r.body and len(r.body) > gdelt.MIN_BODY
    assert "کلیه حقوق" not in r.body  # boilerplate removed by trafilatura
    api_calls = [p for u, p in offline if u == gdelt.API]
    assert len(api_calls) == 28  # one per quarter 2020-2026
    assert all("sourcelang:persian" in p["query"] and p["maxrecords"] == "250" for p in api_calls)


def test_irrelevant_articles_dropped(offline, monkeypatch):
    art = {"url": "https://iranpressnews.com/sport", "title": "فوتبال", "language": "Persian",
           "seendate": "20231218T153000Z"}
    monkeypatch.setattr(gdelt, "article_text", lambda url: "ورزش " * 200)
    outcome, rec = Gdelt()._article(Q, art, art["url"])
    assert outcome == "irrelevant" and rec is None


def test_resume_skips_done_urls(offline):
    src = Gdelt(queries=(Q,))
    assert len(list(src.fetch(None))) == 1
    again = Gdelt(queries=(Q,))
    assert list(again.fetch(None)) == [] and again.stats == {"skipped_done": 3, "duplicate": 2}


def test_max_records_cap(offline):
    assert list(Gdelt(queries=(Q,), resume=False, max_records=0).fetch(None)) == []


def test_request_budget_stops_run_and_next_run_resumes(offline):
    first = Gdelt(queries=(Q,), max_requests=5)
    assert list(first.fetch(None)) == [] and first.api.calls == 5
    second = Gdelt(queries=(Q,), max_requests=40)
    recs = list(second.fetch(None))
    assert len(recs) == 1 and second.api.calls == 28 - 5  # quarters cached by the first run are free


def test_sea_piracy_is_not_hacking():
    assert gdelt.sea_piracy("قراصنة يستولون على ناقلة نفط قبالة سواحل الصومال", "خطف ناقلة", "ar")
    assert not gdelt.sea_piracy("قراصنة صينيون يتجسسون على السفارة الكوبية في واشنطن", "", "ar")
    assert not gdelt.sea_piracy("هجوم إلكتروني على شركة ملاحة بحرية", "اختراق أنظمة السفن", "ar")
    assert not gdelt.sea_piracy("pirates seize tanker", "", "en")


def test_persistent_throttling_ends_run_cleanly(monkeypatch, tmp_path):
    monkeypatch.setattr(gdelt, "CACHE", tmp_path)
    monkeypatch.setattr(gdelt.time, "sleep", lambda s: None)

    def get(url, params=None, **kw):
        raise httpx.HTTPStatusError("429", request=httpx.Request("GET", url), response=_resp(url, 429))

    monkeypatch.setattr(gdelt.http, "get", get)
    with pytest.raises(gdelt.Budget):
        gdelt.Api().articles(Q, date(2023, 10, 1), date(2024, 1, 1))
    assert list(Gdelt(queries=(Q,)).fetch(None)) == []


def test_outlet_table():
    from breachcomber.sources.outlets import outlet
    assert outlet("finance.sina.com.cn") == ("CN", "independent")  # suffix match
    assert outlet("www.radiofarda.com") == ("CZ", "foreign_funded")
    assert outlet("epochtimes.com") == ("US", "exile")
    assert outlet("tass.ru") == ("RU", "state")
    assert outlet("bleepingcomputer.com") == ("US", "independent")  # GDELT says Russia
    assert outlet("unlisted.example") == ("unknown", "unknown")
    assert outlet("com") == outlet(None) == ("unknown", "unknown")


def test_record_carries_outlet():
    art = {"url": "https://www.radiofarda.com/a/x.html", "domain": "radiofarda.com", "language": "Persian",
           "title": "t", "seendate": "20231015T120000Z"}
    p = gdelt.to_record(Q, art, "body").payload
    assert (p["outlet_country"], p["outlet_affiliation"]) == ("CZ", "foreign_funded")
    old = gdelt.to_record(Q, art, "body")
    del old.payload["outlet_country"], old.payload["outlet_affiliation"]
    assert gdelt.with_outlet(old).payload["outlet_affiliation"] == "foreign_funded"
