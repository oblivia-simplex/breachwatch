"""Historical news backfill from the GDELT DOC 2.0 API.

RSS feeds only reach back weeks, so attributed state operations from earlier
years, and the AI-assisted-attack trend before this year, barely appear in the
news source. GDELT DOC 2.0 (https://api.gdeltproject.org/api/v2/doc/doc) is a
free full-text index of world online news, searchable from 2017 on. Its
search runs over the English machine translation of every article
("translingual"), so English terms find Chinese, Arabic, Persian and Russian
reporting when filtered with `sourcelang:`. Native-script keywords don't work
(Chinese terms match arbitrary pages, Arabic ones return nothing), and long
English phrases rarely survive translation verbatim, so the non-English
queries use short generic terms.

Limits found (December 2026):
* At most 250 articles per request (`maxrecords`; `sort=HybridRel` ranks by
  relevance). A STARTDATETIME/ENDDATETIME window longer than about three months
  only searches its last three months (a 2025 query returned exactly its
  October-December results), so every request covers one calendar quarter.
* Queries over roughly 250 characters, or with words under three letters
  ("US"), are rejected with a 200 text reply, "Your query was too short or too
  long"; hence one short OR-group per query.
* One request per 5 seconds is the stated limit, but in practice the API
  returns 429 (after ~15 s) to most requests; about one request in two minutes
  succeeds. Requests are therefore cached on disk once their quarter is over,
  each run makes at most `max_requests` successful calls, and a backfill
  completes over several runs (`since` is ignored: windows already cached
  cost nothing, so each run resumes where the last stopped).
* Monitored volume fell about fourfold from 2017 to 2025, and coverage of any
  single event is thin (e.g. "Nobitex" in June-July 2025: 13 articles).

The query list below is explicit so its balance can be reviewed. Attribution
queries hold one phrase set per attributed state (or a few small states), so
heavily reported states (Russia, China) can't crowd out the rest, and each
query keeps the same number of articles per quarter. Quarters are visited in
an order that spreads a partial run across all years.

Each record is tagged with its outlet's base country and affiliation from
the domain table in `outlets.py` ("unknown" when unlisted), since GDELT's
Chinese, Persian and Russian results come largely from exile, US-funded and
Israeli/Ukrainian outlets.

Each article page is then fetched (robots.txt respected) and its text
extracted with the news source's helpers; pages with under MIN_BODY
characters of text (paywalls, blocks, link aggregators) are dropped, as are
articles failing the language-aware relevance filter. Duplicates are removed
by URL and by near-identical title.
"""

import hashlib
import json
import logging
import os
import re
import time
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from urllib import robotparser
from urllib.parse import urlsplit

import httpx

from .. import config, http
from ..models import RawRecord
from .base import Source
from .news_rss import article_text, fetch_url, is_relevant, sea_piracy
from .outlets import outlet

log = logging.getLogger("breachcomber")

API = "https://api.gdeltproject.org/api/v2/doc/doc"
API_INTERVAL = 8.0  # stated limit is one request per 5 s
RETRY_WAIT = 60.0  # after a 429; shorter retries just meet more 429s
MAX_TRIES = 12
ARTICLE_INTERVAL = 2.0  # per article host, as in news_rss.article_text
MAX_QUERY_LEN = 250
MIN_BODY = 400
MAX_RECORDS = 6000  # hard cap on records yielded per run
# Successful API calls per run (cached quarters don't count).
CACHE = config.CACHE_DIR / "gdelt"

# GDELT `language` names -> ISO 639-1 (payload["lang"], relevance filter).
LANGS = {"English": "en", "Chinese": "zh", "Arabic": "ar", "Persian": "fa", "Russian": "ru"}
# `sourcelang:` filter values per ISO code.
SOURCELANG = {"en": "english", "zh": "chinese", "ar": "arabic", "fa": "persian", "ru": "russian"}


@dataclass(frozen=True)
class Query:
    key: str  # stable id, stored in the payload
    group: str  # "attribution" | "ai" | "native"
    terms: str  # GDELT query without the language filter
    lang: str  # ISO code for `sourcelang:`
    per_quarter: int  # most relevant articles kept per quarter
    states: tuple[str, ...] = ()  # states the operations are attributed to
    tier: int = 2  # 1 runs first in each pass (see `schedule`)


def _or(*phrases: str) -> str:
    return "(" + " OR ".join(f'"{p}"' if " " in p or "-" in p else p for p in phrases) + ")"


# State-attributed operations, in English. Phrases name the state's hackers and
# groups commonly attributed to it by governments, vendors or press of any
# country (including Chinese CVERC, Russian FSB and Iranian claims about the
# US, UK and Israel). Ambiguous group names only appear in multi-word forms.
ATTRIBUTION = (
    ("attr:IL", ("IL",), _or("Israeli hackers", "Israeli cyberattack", "Israeli cyber attack", "Predatory Sparrow",
                             "Gonjeshke Darande", "Israel-linked hackers", "Unit 8200 hackers")),
    ("attr:US-GB", ("US", "GB"), _or("American hackers", "American cyberattack", "NSA hackers", "CIA hackers",
                                     "Equation Group", "CVERC", "British hackers", "GCHQ hackers",
                                     "Five Eyes hackers")),
    ("attr:RU", ("RU",), _or("Russian hackers", "Russian cyberattack", "Sandworm hackers", "APT28", "Fancy Bear",
                             "APT29", "Cozy Bear", "Killnet", "NoName057")),
    ("attr:CN", ("CN",), _or("Chinese hackers", "Chinese cyberattack", "Volt Typhoon", "Salt Typhoon",
                             "Silk Typhoon", "APT41", "APT40", "Mustang Panda")),
    ("attr:IR-KP", ("IR", "KP"), _or("Iranian hackers", "MuddyWater", "CyberAv3ngers", "Handala hackers",
                                     "Charming Kitten", "North Korean hackers", "Lazarus Group", "Kimsuky",
                                     "Andariel")),
    ("attr:UA-BY-IN-PK", ("UA", "BY", "IN", "PK"), _or("Ukrainian hackers", "IT Army of Ukraine",
                                                       "Belarusian hackers", "Cyber Partisans", "Indian hackers",
                                                       "SideWinder", "Patchwork APT", "Pakistani hackers",
                                                       "Transparent Tribe")),
    ("attr:VN-TR-AE-PS-SD", ("VN", "TR", "AE", "PS", "LB", "SD"), _or("Vietnamese hackers", "OceanLotus",
                                                                      "Turkish hackers", "Sea Turtle hackers",
                                                                      "UAE hackers", "Project Raven",
                                                                      "Hamas hackers", "Hezbollah hackers",
                                                                      "Anonymous Sudan")),
)
# AI-assisted and agentic attacks, so the AI trend has history.
AI = (
    ("ai:attack-malware", _or("AI-powered cyberattack", "AI-driven cyberattack", "AI-assisted cyberattack",
                              "AI-powered hacking", "AI-generated malware", "AI-powered malware", "WormGPT",
                              "FraudGPT")),
    ("ai:deepfake-agentic", _or("deepfake fraud", "deepfake scam", "deepfake CFO", "voice cloning scam",
                                "prompt injection attack", "agentic AI attack", "AI agent hacked")),
)
# Chinese, Arabic, Persian and Russian reporting: short generic terms (state
# names and group names rarely translate to the exact English phrase).
NATIVE = _or("hackers", "cyber attack", "cyberattack", "hacker group", "hacking group")
# The generic query saturates (250 a quarter in Arabic and Chinese), so
# operations those outlets attribute to Israel, the US, UK and Ukraine (CVERC,
# FSB, Iranian claims) get their own query; the generic one already ranks
# Russian, Chinese, Iranian and North Korean operations highly.
NATIVE_WEST = (_or("Israel", "Israeli", "American", "United States", "British", "NSA", "CIA", "Ukrainian")
               + " " + _or("hackers", "cyber attack", "cyberattack"))

# Tier 1 is what the other sources lack most: operations attributed to Israel,
# the US and UK, native-language reporting of them, and the AI trend.
TIER1 = {"attr:IL", "attr:US-GB", "ai:attack-malware"}
QUERIES: tuple[Query, ...] = (
    *(Query(key, "attribution", terms, "en", 30, states, 1 if key in TIER1 else 2)
      for key, states, terms in ATTRIBUTION),
    *(Query(key, "ai", terms, "en", 30, (), 1 if key in TIER1 else 2) for key, terms in AI),
    *(Query(f"native-west:{lang}", "native", NATIVE_WEST, lang, 30, ("IL", "US", "GB", "UA"), 1)
      for lang in ("zh", "ar", "fa", "ru")),
    *(Query(f"native:{lang}", "native", NATIVE, lang, 50) for lang in ("zh", "ar", "fa", "ru")),
)


# --- GDELT API -------------------------------------------------------------

def _ts(d: date) -> str:
    return d.strftime("%Y%m%d000000")


def query_string(q: Query) -> str:
    return f"{q.terms} sourcelang:{SOURCELANG[q.lang]}"


class Budget(Exception):
    """This run's API request budget is spent."""


class Api:
    def __init__(self, max_requests: int | None = None):
        self.left = config.GDELT_REQUESTS if max_requests is None else max_requests
        self.calls = 0

    def articles(self, q: Query, start: date, end: date) -> list[dict]:
        """Articles matching `q` seen in [start, end) (at most a quarter), most relevant
        first. Cached on disk once the window is settled. Raises Budget when spent."""
        params = {"query": query_string(q), "mode": "ArtList", "format": "json",
                  "maxrecords": "250", "sort": "HybridRel", "STARTDATETIME": _ts(start), "ENDDATETIME": _ts(end)}
        settled = end < date.today() - timedelta(days=3)
        path = CACHE / (hashlib.sha1(json.dumps(params, sort_keys=True).encode()).hexdigest() + ".json")
        if settled and path.is_file():
            return json.loads(path.read_text())
        if self.left <= 0:
            raise Budget
        for attempt in range(MAX_TRIES):
            try:
                resp = http.get(API, params=params, min_interval=API_INTERVAL, retries=0)
                break
            except (httpx.HTTPStatusError, httpx.TransportError) as e:
                status = e.response.status_code if isinstance(e, httpx.HTTPStatusError) else 0
                if status and status != 429 and status < 500:
                    raise
                log.info("gdelt: %s on %s %s (try %d)", status or type(e).__name__, q.key, start, attempt + 1)
                if attempt == MAX_TRIES - 1:  # GDELT is refusing us for now; stop this run cleanly
                    log.warning("gdelt: still throttled after %d tries; stopping this run", MAX_TRIES)
                    raise Budget from e
                time.sleep(RETRY_WAIT)
        self.left -= 1
        self.calls += 1
        text = resp.text.strip()
        if not text.startswith("{"):  # errors come back as 200 text ("query too short or too long")
            log.warning("gdelt %s %s..%s: %s", q.key, start, end, text[:200])
            return []
        try:
            arts = json.loads(text, strict=False).get("articles", [])
        except json.JSONDecodeError:
            log.warning("gdelt %s %s..%s: unparseable response", q.key, start, end)
            return []
        if settled:
            CACHE.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(arts, ensure_ascii=False))
        return arts


def quarters(start: date, end: date) -> list[tuple[date, date]]:
    """Calendar quarters covering [start, end), oldest first."""
    out, cur = [], date(start.year, (start.month - 1) // 3 * 3 + 1, 1)
    while cur < end:
        m = cur.month + 3
        nxt = date(cur.year + (m > 12), (m - 1) % 12 + 1, 1)
        out.append((max(cur, start), min(nxt, end)))
        cur = nxt
    return out


def schedule(queries: tuple[Query, ...], start: date, end: date) -> list[tuple[Query, date, date]]:
    """(query, quarter) pairs in an order that keeps a partial backfill useful:
    passes over each year's Q2, then Q4, Q1, Q3; within a pass tier-1 queries
    first, newest year first. One pass of tier 1 thus covers every year."""
    rank = {4: 0, 10: 1, 1: 2, 7: 3}
    pairs = [(q, s, e) for s, e in quarters(start, end) for q in queries]
    return sorted(pairs, key=lambda p: (rank[(p[1].month - 1) // 3 * 3 + 1], p[0].tier, -p[1].year,
                                        queries.index(p[0])))


# --- Article pages ---------------------------------------------------------

_robots: dict[str, robotparser.RobotFileParser | None] = {}


def robots_allows(url: str) -> bool:
    """robots.txt check per RFC 9309: missing (4xx) allows, unreachable (5xx/network) disallows."""
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    if origin not in _robots:
        rp = robotparser.RobotFileParser()
        try:
            rp.parse(http.get(f"{origin}/robots.txt", min_interval=ARTICLE_INTERVAL, retries=1).text.splitlines())
        except httpx.HTTPStatusError as e:
            rp = rp if e.response.status_code < 500 else None
            if rp is not None:
                rp.parse([])
        except httpx.HTTPError:
            rp = None
        _robots[origin] = rp
    rp = _robots[origin]
    return rp is not None and rp.can_fetch(config.USER_AGENT, url)


def _crawl_delay(url: str) -> float:
    rp = _robots.get("{0.scheme}://{0.netloc}".format(urlsplit(url)))
    try:
        delay = rp and rp.crawl_delay(config.USER_AGENT)
    except (TypeError, ValueError):
        delay = None
    return float(delay or 0)


def url_key(url: str) -> str:
    """URL identity for dedup: no scheme, www., AMP path or tracking params."""
    parts = urlsplit(fetch_url(url))
    host = re.sub(r":(80|443)$", "", parts.netloc.lower()).removeprefix("www.").removeprefix("m.").removeprefix("amp.")
    path = re.sub(r"/amp/?$|^/amp(?=/)", "", parts.path).rstrip("/")
    return f"{host}{path}{'?' + parts.query if parts.query else ''}"


_SEP = re.compile(r"\s+[-|_:–—]\s+|\s*[|｜_]\s*")


def title_key(title: str) -> str:
    """Near-identical titles collapse: site names (split off at -, |, _, :) and punctuation dropped."""
    t = unicodedata.normalize("NFKC", title or "").lower()
    segments = [s for s in _SEP.split(t) if s.strip()]
    main = max(segments, key=len) if segments else t
    return re.sub(r"[\W_]+", "", main)


def _seendate(s: str | None) -> str | None:
    try:
        return datetime.strptime(s, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).date().isoformat()
    except (TypeError, ValueError):
        return None


def outlet_fields(domain: str | None) -> dict[str, str]:
    """Payload fields naming the outlet's base country and affiliation (see outlets.py)."""
    country, affiliation = outlet(domain)
    return {"outlet_country": country, "outlet_affiliation": affiliation}


def with_outlet(rec: RawRecord) -> RawRecord:
    """`rec` with outlet fields added if missing (records spooled before they existed)."""
    if "outlet_country" not in rec.payload:
        rec.payload.update(outlet_fields(rec.payload.get("domain") or urlsplit(rec.url or "").hostname))
    return rec


def to_record(q: Query, art: dict, body: str) -> RawRecord:
    lang = LANGS.get(art.get("language") or "", (art.get("language") or q.lang).lower())
    return RawRecord(
        source_key=f"gdelt:{url_key(art['url'])}",
        payload={
            "query": q.key,
            "query_group": q.group,
            **({"query_states": list(q.states)} if q.states else {}),
            "lang": lang,
            "title": art.get("title"),
            "link": art["url"],
            "domain": art.get("domain"),
            "seendate": art.get("seendate"),
            "language": art.get("language"),
            "sourcecountry": art.get("sourcecountry"),
            **outlet_fields(art.get("domain") or urlsplit(art["url"]).hostname),
        },
        reported_date=_seendate(art.get("seendate")),
        url=art["url"],
        title=(art.get("title") or "").strip() or None,
        body=body,
    )


class _Done:
    """URLs already handled by an earlier run (kept or rejected), so a resumed
    backfill doesn't fetch the same pages again."""

    def __init__(self, path):
        self.path = path
        self.outcomes: dict[str, str] = {}
        if path and path.is_file():
            for line in path.read_text().splitlines():
                try:
                    d = json.loads(line)
                    self.outcomes[d["k"]] = d["o"]
                except (json.JSONDecodeError, KeyError):
                    continue

    def add(self, key: str, outcome: str) -> None:
        self.outcomes[key] = outcome
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps({"k": key, "o": outcome}) + "\n")


class Gdelt(Source):
    name = "gdelt"
    description = ("Historical news (2020-) from the GDELT DOC 2.0 API: state-attributed cyber operations and "
                   "AI-assisted attacks, in English, Chinese, Arabic, Persian and Russian")
    is_news = True
    narrative = True

    def __init__(self, queries: tuple[Query, ...] = QUERIES, max_records: int = MAX_RECORDS,
                 max_requests: int | None = None, resume: bool = True):
        self.queries = queries
        self.max_records = max_records
        self.api = Api(max_requests)
        self.resume = resume
        self.stats: dict[str, int] = {}
        self.seen_urls: set[str] = set()
        self.seen_titles: set[str] = set()

    def fetch(self, since: str | None) -> Iterator[RawRecord]:
        # `since` is ignored: settled quarters are cached, so re-walking them is
        # free, and a backfill spread over several runs resumes where it stopped.
        done = _Done(CACHE / "articles.jsonl" if self.resume else None)
        n = 0
        pairs = schedule(self.queries, date.fromisoformat(config.START_DATE), date.today() + timedelta(days=1))
        for i, (q, ws, we) in enumerate(pairs, 1):
            try:
                arts = self.api.articles(q, ws, we)[:q.per_quarter]
            except Budget:
                log.info("gdelt: request budget spent at %d/%d (%s %s)", i, len(pairs), q.key, ws)
                return
            for q, art in self._dedup([(q, a) for a in arts]):
                if n >= self.max_records:
                    return
                url = fetch_url(art["url"])
                key = url_key(url)
                if key in done.outcomes:
                    self._count("skipped_done")
                    continue
                outcome, rec = self._article(q, art, url)
                self._count(outcome)
                done.add(key, outcome)
                if rec:
                    n += 1
                    yield rec
            if arts:
                log.info("gdelt: %d/%d %s %s: %d articles, %d api calls so far, %s",
                         i, len(pairs), q.key, ws, len(arts), self.api.calls, self.stats)

    def _count(self, outcome: str) -> None:
        self.stats[outcome] = self.stats.get(outcome, 0) + 1

    def _dedup(self, batch: list[tuple[Query, dict]]) -> list[tuple[Query, dict]]:
        """Drop articles seen before (by URL or near-identical title), interleaving
        queries so each query's most relevant articles come first."""
        by_query: dict[str, list] = {}
        for q, a in batch:
            by_query.setdefault(q.key, []).append((q, a))
        out = []
        for j in range(max((len(v) for v in by_query.values()), default=0)):
            for items in by_query.values():
                if j >= len(items) or not items[j][1].get("url"):
                    continue
                q, art = items[j]
                uk, tk = url_key(art["url"]), title_key(art.get("title", ""))
                if uk in self.seen_urls or (len(tk) >= 12 and tk in self.seen_titles):
                    self._count("duplicate")
                    continue
                self.seen_urls.add(uk)
                if len(tk) >= 12:
                    self.seen_titles.add(tk)
                out.append((q, art))
        return out

    def _article(self, q: Query, art: dict, url: str) -> tuple[str, RawRecord | None]:
        if urlsplit(url).scheme not in ("http", "https") or re.search(r"\.(pdf|docx?|xlsx?|mp4|mp3)$", url, re.I):
            return "not_html", None
        if not robots_allows(url):
            return "robots", None
        delay = _crawl_delay(url)
        if delay > 30:
            return "robots", None
        if delay > ARTICLE_INTERVAL:
            wait = http._last_request.get(httpx.URL(url).host, 0) + delay - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        body = article_text(url)
        if not body or len(body) <= MIN_BODY:
            return "no_body", None
        if body.count("�") > 5:  # page in a legacy charset decoded as UTF-8
            return "garbled", None
        lang = LANGS.get(art.get("language") or "", q.lang)
        if not is_relevant(art.get("title") or "", body[:1500], lang) or sea_piracy(art.get("title") or "", body, lang):
            return "irrelevant", None
        return "kept", to_record(q, art, body)
