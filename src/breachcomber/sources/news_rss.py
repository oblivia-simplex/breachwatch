"""Security news RSS feeds, for ongoing monitoring.

Feeds only carry recent items, so this source watches the present rather
than backfilling history (WordPress feeds can be paged back a little with
`?paged=N`). Articles are pre-filtered to breach-relevant items by keyword and
their main text extracted with trafilatura. No victim is named here: the
generic extractors find it in the text and resolution attaches the article to
an incident.

Outlets based in China, Russia, Iran, the Arab world, Turkey, South and
Southeast Asia, Korea, Japan, Africa and Latin America (state media, local
press, security vendors) are included so coverage and attribution don't rest
only on US/UK/Israeli reporting. Every record carries the outlet's base country
and affiliation (`outlet_country`, `outlet_affiliation`; see `Feed`). Keyword
filters are per language; the rule extractors and headline matching assume
English, so for other languages the victim comes from the LLM pass, which
answers in English. Article pages are fetched only where robots.txt allows.
"""

import calendar
import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import feedparser
import httpx
import trafilatura

from .. import http
from ..models import RawRecord
from .base import Source

log = logging.getLogger("breachcomber")


AFFILIATIONS = ("state", "aligned", "public", "independent", "exile", "foreign_funded", "vendor", "cert", "unknown")


@dataclass(frozen=True)
class Feed:
    key: str
    url: str
    all_relevant: bool = False  # skip the keyword filter (breach-only outlets)
    pageable: bool = False  # WordPress `?paged=N`
    lang: str = "en"  # ISO 639-1; picks the keyword filter
    # Provenance of the outlet, stored with every record (payload
    # outlet_country / outlet_affiliation): ISO2 of where it is based, and one
    # of AFFILIATIONS: state (state-owned or -controlled), public (public
    # broadcaster or agency claiming editorial independence), aligned (privately
    # or party-owned but following a government or party line: Izvestia, Daily
    # Sabah, Asharq Al-Awsat, Al-Manar), independent (other private media),
    # exile (diaspora/opposition), foreign_funded (funded by another
    # government, e.g. VOA, RFE/RL), vendor (security company), cert
    # (government CERT or agency).
    country: str = "unknown"
    affiliation: str = "unknown"
    # False when article pages can't be read (JS interstitials, 401s); the
    # feed's own summary is then the body.
    fetch_body: bool = True


def _f(key: str, url: str, lang: str, country: str, affiliation: str, **kw) -> Feed:
    return Feed(key, url, lang=lang, country=country, affiliation=affiliation, **kw)


# Outlets from inside each region, state media included: general-news feeds of
# state outlets yield little after the keyword filter, but they carry the claims
# (CVERC on the NSA, Iran on Israel, Russia on Ukraine) that US/UK security
# press rarely reports. High-volume general feeds hold only their latest 30-100
# items, so a daily run samples them rather than covering them.
#
# Not included (checked December 2026): Tasnim (DNS fails), Fars and Press TV
# (TLS hostname mismatch), IRIB (timeout), ISNA Persian and Positive
# Technologies' site (unreachable or no feed); Securelist (robots.txt disallows
# */feed); El Universal MX (robots.txt disallows all); Webrazzi (disallows
# /feed/); MediaNama and Folha (robots.txt opts out of AI use / disallows
# article pages for us); Seebug (JS challenge); Al Mayadeen, Caixin Global,
# MyBroadband, Techzim, CISO Advisor, CSIRT Chile, FreeBuf (403/405 to
# non-browser clients); Xinhua, People's Daily, Times of India tech, The Hacker
# BR, Keen Lab (feeds stale for months to years); China Daily, CNCERT,
# CVERC, Qi-An-Xin, Antiy, BI.ZONE, F6, Solar, The Paper, Kompas, The Star MY,
# Boannews, NSFOCUS's Chinese blog, USOM (no working feed; CVERC and CNCERT
# publish HTML listings only).
FEEDS = (
    # English-language security press (US/UK)
    _f("databreaches", "https://databreaches.net/feed/", "en", "US", "independent", all_relevant=True, pageable=True),
    _f("therecord", "https://therecord.media/feed", "en", "US", "vendor"),  # Recorded Future News; ignores ?paged=
    _f("bleepingcomputer", "https://www.bleepingcomputer.com/feed/", "en", "US", "independent"),
    _f("securityweek", "https://www.securityweek.com/feed/", "en", "US", "independent", pageable=True),
    _f("krebs", "https://krebsonsecurity.com/feed/", "en", "US", "independent", pageable=True),
    _f("theregister", "https://www.theregister.com/security/headlines.atom", "en", "GB", "independent"),
    # --- China (PRC)
    _f("anquanke", "https://api.anquanke.com/data/v1/rss", "zh", "CN", "vendor"),  # 安全客 (Qihoo 360) security news
    _f("ithome", "https://www.ithome.com/rss/", "zh", "CN", "independent"),  # IT之家, general tech
    _f("cnbeta", "https://www.cnbeta.com.tw/backend.php", "zh", "CN", "independent"),  # cnBeta, general tech
    _f("4hou", "https://www.4hou.com/feed", "zh", "CN", "independent"),  # 嘶吼 security news
    _f("tencent_security", "https://security.tencent.com/index.php/feed/blog/0", "zh", "CN", "vendor"),  # 腾讯安全应急响应中心
    _f("chinanews_world", "https://www.chinanews.com.cn/rss/world.xml", "zh", "CN", "state"),  # 中国新闻网 (China News Service)
    _f("globaltimes", "https://www.globaltimes.cn/rss/outbrain.xml", "en", "CN", "state"),  # People's Daily group
    _f("cgtn_china", "https://www.cgtn.com/subscribe/rss/section/china.xml", "en", "CN", "state"),
    _f("cgtn_world", "https://www.cgtn.com/subscribe/rss/section/world.xml", "en", "CN", "state"),
    _f("ecns", "http://www.ecns.cn/rss/rss.xml", "en", "CN", "state"),  # China News Service, English
    _f("nsfocus", "https://nsfocusglobal.com/feed/", "en", "CN", "vendor"),  # 绿盟科技
    _f("netlab360", "https://blog.netlab.360.com/rss/", "en", "CN", "vendor"),  # Qihoo 360 Netlab
    _f("threatbook", "https://threatbook.io/blog/rss.xml", "en", "CN", "vendor"),  # 微步在线
    # --- Arabic
    # No Arabic cyber-incident outlet publishes a feed, so these are tech
    # sections plus general-news feeds (low yield, keyword-filtered).
    _f("aitnews", "https://aitnews.com/feed/", "ar", "SA", "independent", pageable=True),  # البوابة العربية للأخبار التقنية
    _f("arabhardware", "https://arabhardware.net/feed", "ar", "EG", "independent"),  # عرب هاردوير, tech
    _f("youm7_tech", "https://www.youm7.com/rss/SectionRss?SectionID=328", "ar", "EG", "state"),  # اليوم السابع (United Media Services)
    _f("aljazeera_ar", "https://www.aljazeera.net/aljazeerarss/", "ar", "QA", "state"),  # الجزيرة, all sections
    _f("skynewsarabia", "https://www.skynewsarabia.com/rss", "ar", "AE", "state"),  # سكاي نيوز عربية (Abu Dhabi), all sections
    _f("alarabiya", "https://www.alarabiya.net/feed/rss2/ar.xml", "ar", "SA", "state"),  # العربية (MBC), all sections
    _f("alarabiya_tech", "https://www.alarabiya.net/feed/rss2/ar/technology.xml", "ar", "SA", "state"),
    _f("aawsat", "https://aawsat.com/feed", "ar", "SA", "aligned"),  # الشرق الأوسط (SRMG, Saudi-aligned)
    _f("aawsat_en", "https://english.aawsat.com/feed", "en", "SA", "aligned"),
    _f("almanar", "https://www.almanar.com.lb/rss", "ar", "LB", "aligned"),  # المنار (Hezbollah-owned)
    _f("almanar_en", "https://english.almanar.com.lb/rss", "en", "LB", "aligned"),
    # --- Turkey
    _f("aa_en", "https://www.aa.com.tr/en/rss/default?cat=guncel", "en", "TR", "state"),  # Anadolu Agency
    _f("aa_en_scitech", "https://www.aa.com.tr/en/rss/default?cat=science-technology", "en", "TR", "state"),
    _f("aa_tr_scitech", "https://www.aa.com.tr/tr/rss/default?cat=bilim-teknoloji", "tr", "TR", "state"),
    _f("trthaber", "https://www.trthaber.com/sondakika_articles.rss", "tr", "TR", "state"),  # TRT Haber, all news
    _f("dailysabah_tech", "https://www.dailysabah.com/rss/business/tech", "en", "TR", "aligned"),  # pro-government
    _f("siberbulten", "https://siberbulten.com/feed/", "tr", "TR", "independent"),  # security news
    # --- Russian
    _f("xakep", "https://xakep.ru/feed/", "ru", "RU", "independent", pageable=True),  # Хакер
    _f("securitymedia", "https://securitymedia.org/rss/", "ru", "RU", "independent"),  # Безопасность для бизнеса
    _f("cnews", "https://www.cnews.ru/inc/rss/news.xml", "ru", "RU", "independent"),  # CNews, general IT
    _f("securitylab", "https://www.securitylab.ru/_services/export/rss/", "ru", "RU", "independent",
       fetch_body=False),  # article pages answer 401
    _f("antimalware", "https://www.anti-malware.ru/news/feed", "ru", "RU", "independent"),
    _f("habr_infosec", "https://habr.com/ru/rss/hubs/infosecurity/articles/?fl=ru", "ru", "RU", "independent"),
    _f("tass", "https://tass.ru/rss/v2.xml", "ru", "RU", "state", fetch_body=False),  # pages are a JS app
    _f("tass_en", "https://tass.com/rss/v2.xml", "en", "RU", "state"),
    _f("ria", "https://ria.ru/export/rss2/archive/index.xml", "ru", "RU", "state"),  # РИА Новости
    _f("rt_en", "https://www.rt.com/rss/", "en", "RU", "state"),
    _f("interfax", "https://www.interfax.ru/rss.asp", "ru", "RU", "independent"),
    _f("izvestia", "https://iz.ru/xml/rss/all.xml", "ru", "RU", "aligned"),  # National Media Group, Kremlin-aligned
    _f("kommersant", "https://www.kommersant.ru/RSS/news.xml", "ru", "RU", "independent"),
    # Russian vendors: their own sites have no feed (or Securelist's robots.txt
    # disallows */feed), but their Habr company blogs do.
    _f("kaspersky_ru", "https://www.kaspersky.ru/blog/feed/", "ru", "RU", "vendor"),
    _f("habr_kaspersky", "https://habr.com/ru/rss/companies/kaspersky/articles/?fl=ru", "ru", "RU", "vendor"),
    _f("habr_pt", "https://habr.com/ru/rss/companies/pt/articles/?fl=ru", "ru", "RU", "vendor"),  # Positive Technologies
    _f("habr_bizone", "https://habr.com/ru/rss/companies/bizone/articles/?fl=ru", "ru", "RU", "vendor"),
    _f("habr_f6", "https://habr.com/ru/rss/companies/f6/articles/?fl=ru", "ru", "RU", "vendor"),  # F6 (ex-F.A.C.C.T.)
    _f("habr_solar", "https://habr.com/ru/rss/companies/solarsecurity/articles/?fl=ru", "ru", "RU", "vendor"),  # Solar (4RAYS)
    # --- Persian / Iran
    _f("digiato", "https://digiato.com/topic/security/feed", "fa", "IR", "independent"),  # security section only
    _f("ictna", "https://www.ictna.ir/rss", "fa", "IR", "independent"),  # ICT news agency
    # IRNA's article pages are a JS redirect interstitial: summaries only.
    _f("irna", "https://www.irna.ir/rss", "fa", "IR", "state", fetch_body=False),
    _f("irna_en", "https://en.irna.ir/rss", "en", "IR", "state", fetch_body=False),
    _f("mehr", "https://www.mehrnews.com/rss", "fa", "IR", "state"),
    _f("mehr_en", "https://en.mehrnews.com/rss", "en", "IR", "state"),
    _f("isna_en", "https://en.isna.ir/rss", "en", "IR", "state", fetch_body=False),
    _f("tehrantimes", "https://www.tehrantimes.com/rss", "en", "IR", "state"),
    # --- South Asia
    _f("thehindu_tech", "https://www.thehindu.com/sci-tech/technology/feeder/default.rss", "en", "IN", "independent"),
    _f("dawn_tech", "https://www.dawn.com/feeds/tech", "en", "PK", "independent"),
    _f("tribune_tech", "https://tribune.com.pk/feed/technology", "en", "PK", "independent"),
    # --- Southeast Asia
    _f("vnexpress_sohoa", "https://vnexpress.net/rss/so-hoa.rss", "vi", "VN", "state"),  # Ministry of Science and Technology
    _f("vnexpress_en", "https://e.vnexpress.net/rss/news.rss", "en", "VN", "state"),
    _f("vietnamplus", "https://www.vietnamplus.vn/rss/congnghe-243.rss", "vi", "VN", "state"),  # Vietnam News Agency
    _f("detik_inet", "https://inet.detik.com/rss", "id", "ID", "independent"),
    _f("antara_tekno", "https://www.antaranews.com/rss/tekno.xml", "id", "ID", "state"),
    _f("rappler_tech", "https://www.rappler.com/technology/feed/", "en", "PH", "independent"),
    _f("inquirer_tech", "https://technology.inquirer.net/feed", "en", "PH", "independent"),
    _f("bangkokpost_biz", "https://www.bangkokpost.com/rss/data/business.xml", "en", "TH", "independent"),
    _f("malaymail", "https://www.malaymail.com/feed/rss/malaysia", "en", "MY", "independent"),
    # --- East Asia
    _f("yonhap_en", "https://en.yna.co.kr/RSS/news.xml", "en", "KR", "public"),
    _f("yonhap_industry", "https://www.yna.co.kr/rss/industry.xml", "ko", "KR", "public"),
    _f("dailysecu", "https://www.dailysecu.com/rss/allArticle.xml", "ko", "KR", "independent"),  # 데일리시큐
    _f("asec", "https://asec.ahnlab.com/en/feed/", "en", "KR", "vendor"),  # AhnLab ASEC
    _f("asec_ko", "https://asec.ahnlab.com/ko/feed/", "ko", "KR", "vendor"),
    _f("scannetsecurity", "https://scan.netsecurity.ne.jp/rss/index.rdf", "ja", "JP", "independent"),
    _f("securitynext", "https://www.security-next.com/feed", "ja", "JP", "independent"),
    # --- Africa
    _f("techcabal", "https://techcabal.com/feed/", "en", "NG", "independent"),
    _f("techpoint", "https://techpoint.africa/feed/", "en", "NG", "independent"),
    _f("premiumtimes", "https://www.premiumtimesng.com/feed", "en", "NG", "independent"),
    _f("itweb", "https://www.itweb.co.za/rss", "en", "ZA", "independent"),
    _f("techcentral", "https://techcentral.co.za/feed/", "en", "ZA", "independent"),
    _f("nation_ke", "https://nation.africa/kenya/rss.xml", "en", "KE", "independent"),
    # --- Latin America
    _f("g1_tec", "https://g1.globo.com/rss/g1/tecnologia/", "pt", "BR", "independent"),
    _f("tecnoblog", "https://tecnoblog.net/feed/", "pt", "BR", "independent"),
    _f("olhardigital", "https://olhardigital.com.br/feed/", "pt", "BR", "independent"),
    _f("infobae_tec", "https://www.infobae.com/arc/outboundfeeds/rss/category/tecno/", "es", "AR", "independent"),
    _f("clarin_tec", "https://www.clarin.com/rss/tecnologia/", "es", "AR", "independent"),
    _f("seguinfo", "https://blog.segu-info.com.ar/feeds/posts/default", "es", "AR", "independent"),
    _f("itsitio", "https://www.itsitio.com/feed/", "es", "AR", "independent"),
    _f("eltiempo_tech", "https://www.eltiempo.com/rss/tecnosfera.xml", "es", "CO", "independent"),
    _f("ciberseguridadlatam", "https://www.ciberseguridadlatam.com/feed/", "es", "CO", "independent"),
    _f("welivesecurity_es", "https://www.welivesecurity.com/es/rss/feed/", "es", "SK", "vendor"),  # ESET LatAm research
)

RELEVANT = re.compile(
    r"\b(data breach|breach(?:ed|es)?|hack(?:ed|ers?)?|ransomware|leak(?:ed|s)?|compromised?|stolen data|"
    r"data theft|cyber ?attack|extortion|exposed|intrusion|unauthori[sz]ed access|security incident|"
    r"malware|spyware|deepfake|phishing)\b",
    re.I,
)
# No word boundaries: Chinese has none, and Arabic/Persian attach prefixes
# (ال, و, ب) and Russian inflects, so these match stems anywhere. Bare
# "data"/"attack" words are left out: general-news feeds are full of them.
RELEVANT_BY_LANG = {
    "zh": re.compile(
        r"数据泄[露漏]|泄[露漏]|外泄|勒索|黑客|入侵|网络攻击|遭攻击|被攻击|窃取|被盗|拖库|撞库|"
        r"資料外洩|洩[露漏]|駭客|網[路絡]攻擊"
    ),
    "ar": re.compile(
        # تسريب alone is mostly leaked memos and phone renders; require data.
        r"اختراق|خترق|قرصنة|قراصنة|هاكر|برامج الفدية|برمجيات الفدية|فدية|"
        r"(?:تسريب|تسرب|تسريبات)\s+(?:\S+\s+){0,2}?(?:ال)?(?:بيانات|معلومات)|"
        r"هجوم سيبراني|هجمات سيبرانية|هجوم إلكتروني|هجمات إلكترونية|الهجوم السيبراني|الهجمات السيبرانية|"
        r"خرق (?:أمني|البيانات|بيانات)|سرقة (?:البيانات|بيانات)|بيانات مسربة"
    ),
    "ru": re.compile(
        r"утечк|утекл|слив данных|слили|взлом|хакер|вымогател|шифровальщик|кибератак|"
        r"компрометац|скомпрометир|похитил|похищен",
        re.I,
    ),
    "fa": re.compile(
        r"(?<![\u0600-\u06FF])هک(?!تار)|نشت|افشای اطلاعات|سرقت اطلاعات|باج[\u200c ]?افزار|"
        r"حمله سایبری|حملات سایبری|نفوذ|رخنه"
    ),
    "pt": re.compile(
        r"vazamento|vazad[oa]s?|vazou|ataque hacker|hacker|ciberataque|ataque cibern[eé]tico|"
        r"invas[aã]o (?:hacker|de sistemas?|cibern)|invadid[oa]s? por|sequestro de dados|roubo de dados|"
        r"dados (?:expostos|roubados|vazados)|criminosos virtuais|cibercriminos",
        re.I,
    ),
    "es": re.compile(
        r"filtraci[oó]n(?:es)? (?:de|masiva)|(?:datos|informaci[oó]n) filtrad|fuga de (?:datos|informaci)|"
        r"hacke[oó]|hackead[oa]|hackers?|ciberataque|"
        r"ataque (?:cibern[eé]tico|inform[aá]tico)|secuestro de datos|robo de (?:datos|informaci)|"
        r"datos expuestos|brecha de (?:seguridad|datos)|vulneraci[oó]n de datos|ciberdelincuentes|ciberdelito",
        re.I,
    ),
    "id": re.compile(
        r"kebocoran data|bocor(?:an)? data|data\s+(?:\S+\s+){0,3}bocor|peretas|diretas|meretas|serangan siber|"
        r"dibobol|pembobolan|hacker|"
        r"pencurian data|kejahatan siber|ransomware",
        re.I,
    ),
    "vi": re.compile(
        r"rò rỉ|lộ lọt|lộ dữ liệu|tin tặc|hacker|tấn công mạng|mã độc tống tiền|xâm nhập|"
        r"đánh cắp dữ liệu|đánh cắp thông tin|mã độc",
        re.I,
    ),
    # Bare sızıntı / bocor / filtración are also product-render "leaks".
    "tr": re.compile(
        r"veri sız|verileri sız|sızdırıl|siber saldırı|hacker|bilgisayar korsan|fidye yazılım|"
        r"veri ihlali|hacklen|siber casus",
        re.I,
    ),
    "ko": re.compile(r"해킹|해커|유출|랜섬웨어|사이버\s?공격|침해\s?사고|악성\s?코드|탈취|북한\s?해커"),
    "ja": re.compile(r"不正アクセス|情報漏え?い|漏洩|流出|ランサムウェア|サイバー攻撃|ハッカー|マルウェア|乗っ取り|侵害"),
}
# Tracking parameters stripped before fetching an article (Al Jazeera's
# robots.txt disallows `?traffic_source=`, which its feed links carry).
TRACKING_PARAMS = re.compile(r"^(utm_\w+|traffic_source|at_medium|at_campaign)$")
MAX_BODY = 20_000
BACKFILL_PAGES = 20  # pages per pageable feed when `since` is None


# Arabic قراصنة means both hackers and sea pirates; a maritime headline with no cyber
# vocabulary is about ships.
_SEA = re.compile(r"سفين|ناقل[ةت]|السفن|بحري|القرصنة البحرية|سواحل|خليج عدن")
_CYBER_AR = re.compile(r"سيبران|إلكترون|اختراق|خترق|برمجي|بيانات|إنترنت")


def sea_piracy(title: str, body: str, lang: str) -> bool:
    """Arabic article about maritime piracy rather than hacking."""
    return lang == "ar" and bool(_SEA.search(title)) and not _CYBER_AR.search(f"{title} {body[:1500]}")


def is_relevant(title: str, summary: str, lang: str = "en") -> bool:
    """Breach-related by keyword. Non-English text also gets the English
    pattern, since names like "ransomware" or "LockBit hack" often stay English."""
    text = f"{title} {summary}"
    native = RELEVANT_BY_LANG.get(lang)
    if sea_piracy(title, summary, lang):
        return False
    return bool(RELEVANT.search(text) or (native and native.search(text)))


def fetch_url(link: str) -> str:
    """`link` without tracking query parameters."""
    parts = urlsplit(link)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if not TRACKING_PARAMS.match(k)]
    return urlunsplit(parts._replace(query=urlencode(query)))


def _published(entry) -> str | None:
    t = entry.get("published_parsed") or entry.get("updated_parsed")
    if not t:  # some feeds (Youm7) omit dates but put them in the URL
        m = re.search(r"/(20\d\d)/(\d\d)/(\d\d)/", entry.get("link") or "")
        return "-".join(m.groups()) if m else None
    return datetime.fromtimestamp(calendar.timegm(t), UTC).date().isoformat()


def _strip_html(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html or "")).strip()


def entries(feed: Feed, since: str | None) -> Iterator[dict]:
    """Feed entries newest first, paging back (if supported) until older than `since`."""
    max_pages = BACKFILL_PAGES if since is None else 50
    pages = range(1, max_pages + 1) if feed.pageable else [1]
    seen: set[str] = set()
    for page in pages:
        url = feed.url if page == 1 else f"{feed.url}{'&' if '?' in feed.url else '?'}paged={page}"
        try:
            parsed = feedparser.parse(http.get(url, min_interval=2.0).content)
        except httpx.HTTPStatusError:
            return  # past the last page (WordPress returns 404)
        fresh = [e for e in parsed.entries if (e.get("id") or e.get("link")) not in seen]
        if not fresh:
            return  # empty, or the feed ignored `paged` and repeated itself
        seen.update(e.get("id") or e.get("link") for e in fresh)
        oldest = None
        for e in fresh:
            published = _published(e)
            oldest = min(filter(None, [oldest, published]), default=None)
            if since and published and published < since:
                continue
            yield e
        if since and oldest and oldest < since:
            return


def article_text(url: str) -> str | None:
    try:
        # Raw bytes: trafilatura detects the encoding itself, where resp.text guesses wrong
        # (and garbles the page) when a server sends no charset.
        html = http.get(url, min_interval=2.0, retries=2).content
    except httpx.HTTPError:
        return None
    text = trafilatura.extract(html, include_comments=False, include_tables=False)
    return text[:MAX_BODY] if text else None


def to_record(feed: Feed, entry, body: str | None) -> RawRecord:
    summary = _strip_html(entry.get("summary", ""))
    return RawRecord(
        source_key=f"{feed.key}:{entry.get('id') or entry.get('link')}",
        payload={
            "feed": feed.key,
            "title": entry.get("title"),
            "link": entry.get("link"),
            "published": entry.get("published"),
            "tags": [t.get("term") for t in entry.get("tags", [])],
            "summary": summary,
            # Only non-English records carry "lang" (absent means "en").
            **({"lang": feed.lang} if feed.lang != "en" else {}),
            "outlet_country": feed.country,
            "outlet_affiliation": feed.affiliation,
        },
        reported_date=_published(entry),
        url=entry.get("link"),
        title=entry.get("title"),
        body=body or summary or None,
    )


class News(Source):
    name = "news"
    description = ("Security and regional news RSS feeds: US/UK security press, plus state media, local press "
                   "and security vendors in China, Russia, Iran, the Arab world, Turkey, South/Southeast/East Asia, "
                   "Africa and Latin America, each tagged with outlet country and affiliation")
    is_news = True
    narrative = True

    def __init__(self, feeds: tuple[Feed, ...] = FEEDS):
        self.feeds = feeds

    def fetch(self, since: str | None) -> Iterator[RawRecord]:
        from .gdelt import robots_allows  # gdelt imports this module

        seen: set[str] = set()  # links already taken from an earlier feed this run
        for feed in self.feeds:
            try:
                for entry in entries(feed, since):
                    title = entry.get("title", "")
                    summary = _strip_html(entry.get("summary", ""))
                    if not feed.all_relevant and not is_relevant(title, summary, feed.lang):
                        continue
                    link = fetch_url(entry["link"]) if entry.get("link") else None
                    if link in seen:  # e.g. a vendor's Habr post also in the Habr hub feed
                        continue
                    if link:
                        seen.add(link)
                    body = article_text(link) if link and feed.fetch_body and robots_allows(link) else None
                    if body and len(body) < len(summary):  # interstitial or teaser page
                        body = None
                    yield to_record(feed, entry, body)
            except httpx.HTTPError as e:  # one broken feed shouldn't stop the others
                log.warning("news: feed %s failed: %r", feed.key, e)
