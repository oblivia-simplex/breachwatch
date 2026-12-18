import re
import types

import pytest

from breachcomber.sources import news_rss
from breachcomber.sources.news_rss import Feed, entries, is_relevant

RSS = """<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
<item><title>{t1}</title><link>https://x.test/{i1}</link><guid>{i1}</guid><pubDate>{d1}</pubDate><description>s</description></item>
</channel></rss>"""


def test_relevance_filter():
    assert is_relevant("Hospital hit by ransomware attack", "")
    assert is_relevant("Acme discloses data breach", "")
    assert not is_relevant("Startup raises $50 million", "funding round")


def test_paging_stops_when_feed_repeats(monkeypatch):
    page = RSS.format(t1="breach", i1="a", d1="Tue, 15 Dec 2026 10:00:00 +0000")
    calls = []
    monkeypatch.setattr(news_rss.http, "get",
                        lambda url, **kw: calls.append(url) or types.SimpleNamespace(content=page.encode()))
    got = list(entries(Feed("f", "https://x.test/feed", pageable=True), since="2026-12-01"))
    assert len(got) == 1 and len(calls) == 2


def test_paging_stops_before_since(monkeypatch):
    pages = {1: ("a", "Tue, 15 Dec 2026 10:00:00 +0000"), 2: ("b", "Mon, 30 Nov 2026 10:00:00 +0000"),
             3: ("c", "Sun, 01 Nov 2026 10:00:00 +0000")}

    def get(url, **kw):
        n = int(url.split("paged=")[1]) if "paged=" in url else 1
        i, d = pages[n]
        return types.SimpleNamespace(content=RSS.format(t1="breach", i1=i, d1=d).encode())

    monkeypatch.setattr(news_rss.http, "get", get)
    got = list(entries(Feed("f", "https://x.test/feed", pageable=True), since="2026-12-01"))
    assert [e["id"] for e in got] == ["a"]


def test_to_record():
    e = {"id": "g1", "link": "https://x.test/a", "title": "Breach", "summary": "<p>Hi</p>",
         "published_parsed": (2026, 12, 15, 10, 0, 0, 0, 0, 0)}
    rec = news_rss.to_record(Feed("f", "u"), e, None)
    assert rec.source_key == "f:g1"
    assert rec.reported_date == "2026-12-15"
    assert rec.body == "Hi" and rec.org_name is None


def test_relevance_filter_chinese():
    assert is_relevant("富士康被勒索 1 亿：55GB 员工数据挂上暗网", "", "zh")
    assert is_relevant("巴诺书店证实第三方服务商数据泄露", "", "zh")
    assert is_relevant("某医院遭黑客入侵", "", "zh")
    assert is_relevant("台灣電信業者遭駭客攻擊 資料外洩", "", "zh")  # traditional script
    assert not is_relevant("苹果 iOS 27.4 开发者预览版 Beta 发布", "", "zh")
    # The Chinese pattern only applies to Chinese feeds.
    assert not is_relevant("某医院遭黑客入侵", "", "en")


def test_relevance_filter_arabic():
    assert is_relevant("قراصنة يوقفون إمدادات الغذاء في أكبر متاجر أستراليا", "", "ar")
    assert is_relevant("تسريب بيانات EVE Online يربط بعض اللاعبين بهوياتهم الحقيقية", "", "ar")
    assert is_relevant("قراصنة يخترقون 80 جهة حكومية", "", "ar")
    assert is_relevant("المستشفى يتعرض لهجوم ببرامج الفدية", "", "ar")
    assert is_relevant("وزارة الصحة تعلن عن هجوم سيبراني", "", "ar")
    # A leaked memo or phone render is not a data leak.
    assert not is_relevant("بريطانيا تحقق في تسريب مذكرة بشأن علاقة ترامب وبوتين", "", "ar")
    assert not is_relevant("ظهور ثلاث مقاسات للشاشة في تسريب سلسلة Huawei Pura 100", "", "ar")
    assert not is_relevant("السعودية ترأس مجموعة العشرين", "", "ar")


def test_relevance_filter_russian():
    assert is_relevant("Хакеры похитили данные 500 000 пассажиров авиакомпании Ryanair", "", "ru")
    assert is_relevant("Etherscan подтвердил взлом своих серверов", "", "ru")
    assert is_relevant("Утечка данных клиентов банка", "", "ru")
    assert is_relevant("Кибератаки обошлись розничной сети в $180 млн", "", "ru")
    assert is_relevant("Вымогатели требуют выкуп у больниц", "", "ru")
    assert not is_relevant("Представлен космический корабль", "", "ru")


def test_relevance_filter_persian():
    assert is_relevant("حمله سایبری به نستله؛ هکرها ۸۰ میلیون دلار باج می‌خواهند", "", "fa")
    assert is_relevant("نشت اطلاعات میلیون‌ها کاربر", "", "fa")
    assert is_relevant("حمله باج‌افزاری به بیمارستان", "", "fa")
    assert not is_relevant("کهکشان‌های دوردست", "", "fa")  # contains هک inside a word


def test_non_english_feeds_also_match_english_terms():
    assert is_relevant("LockBit ransomware 声称攻击某公司", "", "zh")
    assert is_relevant("Новости", "data breach at Acme", "ru")


def test_feed_languages():
    langs = {f.lang for f in news_rss.FEEDS}
    assert {"en", "zh", "ar", "ru", "fa"} <= langs
    assert langs - {"en"} <= news_rss.RELEVANT_BY_LANG.keys()
    assert len({f.key for f in news_rss.FEEDS}) == len(news_rss.FEEDS)


def test_to_record_lang():
    e = {"id": "g1", "link": "https://x.test/a", "title": "数据泄露", "summary": ""}
    assert news_rss.to_record(Feed("f", "u", lang="zh"), e, "body").payload["lang"] == "zh"
    # English records omit it ("en" is the default).
    assert "lang" not in news_rss.to_record(Feed("f", "u"), e, "body").payload


def test_fetch_url_strips_tracking():
    assert news_rss.fetch_url("https://www.aljazeera.net/news/2026/12/16/x?traffic_source=rss") == \
        "https://www.aljazeera.net/news/2026/12/16/x"
    assert news_rss.fetch_url("https://b.test/a?at_medium=RSS&at_campaign=rss&id=3") == "https://b.test/a?id=3"
    assert news_rss.fetch_url("https://y.test/rss?SectionID=328") == "https://y.test/rss?SectionID=328"


def test_published_falls_back_to_url_date():
    assert news_rss._published({"link": "https://www.youm7.com/story/2026/12/16/x/7655971"}) == "2026-12-16"
    assert news_rss._published({"link": "https://x.test/a"}) is None


# --- Outlet provenance, new languages, fetch() over saved feeds ------------

from pathlib import Path

import httpx

from breachcomber.sources import gdelt

FIX = Path(__file__).parent / "fixtures"


def test_every_feed_has_provenance():
    for f in news_rss.FEEDS:
        assert re.fullmatch(r"[A-Z]{2}", f.country), f.key
        assert f.affiliation in news_rss.AFFILIATIONS and f.affiliation != "unknown", f.key
    affs = {f.affiliation for f in news_rss.FEEDS}
    assert {"state", "independent", "vendor"} <= affs
    # Coverage from inside the regions the US/UK press under-reports.
    countries = {f.country for f in news_rss.FEEDS}
    assert {"CN", "RU", "IR", "TR", "SA", "IN", "PK", "VN", "ID", "KR", "JP", "NG", "ZA", "BR", "AR"} <= countries
    state = {f.country for f in news_rss.FEEDS if f.affiliation == "state"}
    assert {"CN", "RU", "IR", "TR"} <= state


def test_to_record_carries_outlet():
    e = {"id": "g1", "link": "https://x.test/a", "title": "Breach", "summary": ""}
    p = news_rss.to_record(Feed("f", "u", country="RU", affiliation="state"), e, "body").payload
    assert p["outlet_country"] == "RU" and p["outlet_affiliation"] == "state"
    assert news_rss.to_record(Feed("f", "u"), e, "body").payload["outlet_affiliation"] == "unknown"


def test_relevance_filter_new_languages():
    assert is_relevant("Gol informa vazamento de dados pessoais de clientes", "", "pt")
    assert is_relevant("Prefeitura sofre ataque hacker", "", "pt")
    assert not is_relevant("Câmara aprova regras para inteligência artificial", "", "pt")
    assert is_relevant("Ciberataque paraliza al supermercado", "", "es")
    assert is_relevant("Filtración de datos de 2 millones de clientes", "", "es")
    assert not is_relevant("Filtran el diseño del nuevo iPhone", "", "es")  # product render leak
    assert is_relevant("Biznet Gio Mulai Pulih Usai Ransomware", "", "id")
    assert is_relevant("Data pelanggan bocor ke forum", "", "id")
    assert not is_relevant("Spesifikasi HP lipat bocor jelang peluncuran", "", "id")
    assert is_relevant("Gần 80 cơ quan chính phủ Mỹ bị hacker dùng AI tấn công", "", "vi")
    assert is_relevant("Nhật Bản: Gần 4.900 dữ liệu thẻ tín dụng bị rò rỉ", "", "vi")
    assert is_relevant("ABD'li sigorta şirketi MetLife, veri ihlali yaşadığını duyurdu", "", "tr")
    assert is_relevant("Bankaya siber saldırı", "", "tr")
    assert not is_relevant("Nova 17 SE bataryası sızıntıya göre 10.000 mAh olabilir", "", "tr")
    assert not is_relevant("Uyuşturucu ele geçirildi", "", "tr")
    assert is_relevant("스마일게이트 내부 시스템 해킹…이용자 이메일 유출 확인", "", "ko")
    assert not is_relevant("티맥스티베로, 기업 AI 성과 위한 4대 요건 제시", "", "ko")
    assert is_relevant("タワーレコード オンラインに不正アクセス、会員情報が流出", "", "ja")
    assert not is_relevant("新製品を発表", "", "ja")


def test_relevance_filter_persian_hectare():
    assert not is_relevant("کشت ۷۲۰ هکتار کلزا در مرودشت", "", "fa")
    assert is_relevant("هکرها به بانک حمله کردند", "", "fa")


def _resp(url, text="", status=200):
    return httpx.Response(status, request=httpx.Request("GET", url), text=text)


@pytest.fixture
def offline(monkeypatch):
    """Feeds and articles served from saved fixtures; robots.txt allows all
    except on blocked.test."""
    pages = {
        "https://g1.test/rss": (FIX / "news" / "g1_tec.xml").read_text(),
        "https://kr.test/rss": (FIX / "news" / "dailysecu.xml").read_text(),
    }
    article = (FIX / "gdelt" / "article_fa.html").read_text()
    calls = []

    def get(url, params=None, **kw):
        calls.append(url)
        host = httpx.URL(url).host
        if url.endswith("/robots.txt"):
            return _resp(url, "User-agent: *\nDisallow: /\n" if host == "www.dailysecu.com" else "")
        if url in pages:
            return _resp(url, pages[url])
        if host == "down.test":
            raise httpx.ConnectError("down")
        return _resp(url, article)

    monkeypatch.setattr(news_rss.http, "get", get)
    monkeypatch.setattr(gdelt.http, "get", get)
    monkeypatch.setattr(gdelt, "_robots", {})
    return calls


def test_fetch_saved_feeds(offline):
    feeds = (
        Feed("down", "https://down.test/rss", country="XX", affiliation="independent"),  # broken feed is skipped
        Feed("g1_tec", "https://g1.test/rss", lang="pt", country="BR", affiliation="independent"),
        Feed("dailysecu", "https://kr.test/rss", lang="ko", country="KR", affiliation="independent"),
    )
    recs = list(news_rss.News(feeds).fetch(None))
    g1 = [r for r in recs if r.payload["feed"] == "g1_tec"]
    kr = [r for r in recs if r.payload["feed"] == "dailysecu"]
    # Only the two breach items of four pass the Portuguese filter; bodies come from the article page.
    assert [r.title[:4] for r in g1] == ["Gol ", "O 'a"]
    assert all(len(r.body) > 400 and r.payload["outlet_country"] == "BR" and r.payload["lang"] == "pt" for r in g1)
    # dailysecu.com's robots.txt disallows us: no article fetch, the feed summary is the body.
    assert len(kr) == 2 and all(r.payload["outlet_country"] == "KR" for r in kr)
    assert not any("dailysecu.com/news/" in u for u in offline)
    assert all(r.body == r.payload["summary"] for r in kr)


def test_fetch_body_off_and_cross_feed_dedup(offline):
    feeds = (
        Feed("a", "https://g1.test/rss", lang="pt", country="BR", affiliation="independent", fetch_body=False),
        Feed("b", "https://g1.test/rss", lang="pt", country="BR", affiliation="independent"),
    )
    recs = list(news_rss.News(feeds).fetch(None))
    assert [r.payload["feed"] for r in recs] == ["a", "a"]  # the second feed's copies are dropped
    assert not any("/noticia/" in u for u in offline)  # no article page fetched
