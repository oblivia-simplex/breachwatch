"""Normalization helpers: organization names, domains, dates, countries, numbers."""

import re
import unicodedata
from datetime import date, datetime

import pycountry
import tldextract
from dateutil import parser as dateparser

_extract = tldextract.TLDExtract(suffix_list_urls=())  # bundled snapshot, no network

_LEGAL_SUFFIXES = re.compile(
    r"\b(incorporated|inc|corporation|corp|company|co|llc|l\.l\.c|llp|lp|ltd|limited|plc|gmbh|ag|sa|s\.a|"
    r"srl|s\.r\.l|spa|s\.p\.a|bv|b\.v|nv|n\.v|oy|ab|as|a/s|pty|pte|kk|sas|sarl|holdings?|group)\b\.?",
    re.I,
)
_DBA = re.compile(r"\b(d/?b/?a|doing business as|a/?k/?a|f/?k/?a|formerly)\b.*$", re.I)
_DOMAIN_LIKE = re.compile(r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/?$", re.I)


def domain_of(text: str | None) -> str | None:
    """Registered domain if `text` is (or is a URL of) a domain, e.g. 'shop.acme.co.uk' -> 'acme.co.uk'."""
    if not text:
        return None
    m = _DOMAIN_LIKE.match(text.strip())
    if not m:
        return None
    ext = _extract(m.group(1))
    if not ext.suffix or not ext.domain:
        return None
    return f"{ext.domain}.{ext.suffix}".lower()


def org_key(name: str) -> str:
    """Blocking key for entity resolution: lowercase, ASCII, no legal suffixes or punctuation."""
    if dom := domain_of(name):
        name = _extract(dom).domain
    s = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    s = re.sub(r"\[.*?\]|\(.*?\)", " ", s)  # "[UPDATE]", "(formerly X)"
    s = _DBA.sub(" ", s)
    s = s.replace("&", " and ")
    s = _LEGAL_SUFFIXES.sub(" ", s)
    s = re.sub(r"^the\s+", "", s.strip())
    s = re.sub(r"[^a-z0-9]+", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def iso_date(value) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    try:
        return dateparser.parse(str(value), default=datetime(2000, 1, 1)).date().isoformat()
    except ValueError, OverflowError:
        return None


_COUNTRY_OVERRIDES = {"uk": "GB", "usa": "US", "united states of america": "US", "russia": "RU",
                      "south korea": "KR", "korea": "KR", "iran": "IR", "taiwan": "TW", "vietnam": "VN",
                      "czech republic": "CZ", "turkey": "TR", "türkiye": "TR"}


def country_code(value: str | None) -> str | None:
    """ISO 3166-1 alpha-2 code from a code or country name."""
    if not value:
        return None
    v = value.strip()
    if v.lower() in _COUNTRY_OVERRIDES:
        return _COUNTRY_OVERRIDES[v.lower()]
    try:
        if len(v) == 2:
            c = pycountry.countries.get(alpha_2=v.upper())
        elif len(v) == 3:
            c = pycountry.countries.get(alpha_3=v.upper())
        else:
            c = pycountry.countries.lookup(v)
        return c.alpha_2 if c else None
    except LookupError:
        return None


_GENERIC_TLDS = {"com", "net", "org", "info", "biz", "io", "co", "ai", "app", "me", "tv", "gg", "xyz"}


def country_from_domain(domain: str | None) -> str | None:
    """Country from a ccTLD (weak signal; generic TLDs return None)."""
    if not domain:
        return None
    tld = domain.rsplit(".", 1)[-1].lower()
    if tld in _GENERIC_TLDS or len(tld) != 2:
        return None
    return country_code("GB" if tld == "uk" else tld)


_MULT = {"thousand": 1e3, "k": 1e3, "million": 1e6, "m": 1e6, "mn": 1e6, "billion": 1e9, "bn": 1e9, "b": 1e9}


def parse_number(text: str) -> float | None:
    """'1,234', '2.5 million', '3.1M', '1.2bn' -> float."""
    m = re.match(r"\s*([\d][\d,\.]*)\s*(thousand|million|billion|mn|bn|[kmb])?\b", text, re.I)
    if not m:
        return None
    num = m.group(1).rstrip(".,")
    if m.group(2):
        num = num.replace(",", "")
    elif re.fullmatch(r"\d{1,3}(,\d{3})+", num) or re.fullmatch(r"\d{1,3}(\.\d{3})+", num):
        num = re.sub(r"[,.]", "", num)  # thousands separators
    else:
        num = num.replace(",", "")
    try:
        value = float(num)
    except ValueError:
        return None
    return value * _MULT.get((m.group(2) or "").lower(), 1)
