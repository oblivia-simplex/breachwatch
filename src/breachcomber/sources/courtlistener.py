"""Data-breach class-action settlements from CourtListener's RECAP archive.

Settlements are the most common public dollar figure attached to a breach: the
approval motion or order states the settlement fund and usually the class size.
One record per docket. The search API finds dockets with preliminary/final
approval filings in breach cases; their PDFs come from RECAP's public storage
(already purchased and shared by RECAP users, so nothing is bought from PACER).

Settlements land one to three years after the breach, so resolution attaches
these records to an earlier incident by the defendant's name (`lagged`)
instead of clustering them by date.
"""

import io
import re
from collections import Counter

from pypdf import PdfReader

from .. import http
from ..config import CACHE_DIR, START_DATE, USER_AGENT, api_key
from ..models import RawRecord
from .base import Source, structured

API = "https://www.courtlistener.com/api/rest/v4/"
STORAGE = "https://storage.courtlistener.com/"
SEARCH_INTERVAL = 13  # the API allows 5 requests a minute
MAX_SEARCH_PAGES = 120  # ~2,400 dockets; a backstop, the query matches about 1,100
QUERY = ('("data breach" OR "data security incident" OR "cybersecurity incident" OR ransomware OR cyberattack '
         'OR "cyber attack") AND description:("preliminary approval" OR "final approval")')
MAX_PAGES = 15  # pages of a PDF to read; amounts and class size are stated early
DOCS_PER_DOCKET = 2

# Which filings state the deal best, best first.
_DOC_RANK = [
    re.compile(r"order\b.*final approval|final approval order|final judgment", re.I),
    re.compile(r"(motion|memorandum|brief).*final approval", re.I),
    re.compile(r"(motion|memorandum|brief).*preliminary approval", re.I),
    re.compile(r"settlement agreement", re.I),
    re.compile(r"preliminary approval", re.I),
]

# Breach captions only: "Privacy Litigation" captions are tracking/data-sharing cases, not breaches.
_IN_RE = re.compile(r"^in\s+re:?\s+(.+?)\s+(?:(?:customer|consumer)\s+)?(?:data\s+(?:breach|security)|"
                    r"security\s+incident|cyber\s*security|cyber[- ]?attack|ransomware)\b", re.I)
_VERSUS = re.compile(r"\bv(?:s)?\.\s+(.+)$", re.I)

_FUND = re.compile(r"settlement fund|common fund|non-?\s?reversionary|settlement amount|aggregate|total of|"
                   r"agreed to (?:pay|make available|fund)", re.I)
# Briefs cite other settlements as benchmarks ("Yahoo!, 2020 WL 4212811 (approving a settlement fund of
# $117.5 million)"); citation markers rule a sentence out.
_NOT_FUND = re.compile(r"\bv\.\s|recovery in|approving|\((?:creating|establishing|granting|expressing)|\d”\)|’”\)|at \*\d|"
                       r"percent of|"
                       r"one-third|amount in controversy|\brequest|\bF\.\s?(?:\dd|Supp)|\bWL\s?\d|Cir\.|\bLitig\.|attorney|counsel|fees?\b|\beach\b|service award|incentive award|per (?:class member|claimant|"
                       r"person|individual)|up to \$[\d,.]+ (?:per|for|in)|reimbursement of up|cash payment|"
                       r"documented (?:losses|out-of-pocket)|lost time|filing fee", re.I)
_AMOUNT = re.compile(r"\$\s?(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)(?:\.\d{2})?\s*(million|billion)?", re.I)
_CLASS = re.compile(r"(?:approximately|about|roughly|consisting of|comprised of|includes?)\s+"
                    r"(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?\s*million)\s+(?:settlement\s+)?(?:class\s+members|"
                    r"individuals|persons|people|patients|consumers|members)", re.I)


# Filings in data-breach cases say so over and over; wage, ERISA and securities settlements
# that touch on a cyberattack in passing don't. Privacy cases (tracking, data sharing) talk
# about personal data constantly, so only breach-specific terms count.
_BREACH_TERMS = re.compile(r"data breach|data security incident|cybersecurity incident|security incident|"
                           r"cyber-?attack|cyber incident|ransomware|hack(?:ed|ers?|ing)?\b", re.I)
MIN_BREACH_TERMS = 4
_PRIVACY_CAPTION = re.compile(r"privacy", re.I)


def is_breach_case(case_name: str, texts: list[str]) -> bool:
    if _IN_RE.match(case_name.strip()):
        return True
    if _PRIVACY_CAPTION.search(case_name):
        return False
    return any(len(_BREACH_TERMS.findall(t)) >= MIN_BREACH_TERMS for t in texts)


def defendant(case_name: str) -> str | None:
    """The breached organization from a caption ("In re X Data Breach Litigation", "Doe v. X")."""
    name = re.sub(r"\s+", " ", case_name).strip()
    if m := _IN_RE.match(name):
        return m.group(1).strip(" ,.")
    if m := _VERSUS.search(name):
        d = re.sub(r",?\s+et\s+al\.?$|\s+d/b/a\s+.*$", "", m.group(1), flags=re.I).strip(" ,.")
        return d or None
    return None


def _dollars(num: str, scale: str | None) -> float:
    v = float(num.replace(",", ""))
    return v * {"million": 1e6, "billion": 1e9}.get((scale or "").lower(), 1)


def _sentences(text: str) -> list[str]:
    # Record bodies hold one excerpt sentence per line, under "[document]" headers.
    if "\n[" in "\n" + text:
        return [ln for ln in text.splitlines() if ln and not ln.startswith("[")]
    flat = re.sub(r"\s+", " ", text)
    return re.split(r"(?<=[.;])(?<! v\.)(?<!\bal\.)(?<!No\.)(?<!U\.S\.)\s+(?=[A-Z(“\"])", flat)


def settlement_amount(text: str) -> tuple[float, str] | None:
    """(amount, evidence sentence): the fund size stated most often in sentences about the fund."""
    seen: Counter[float] = Counter()
    evidence: dict[float, str] = {}
    for s in _sentences(text):
        if "$" not in s or not _FUND.search(s) or _NOT_FUND.search(s):
            continue
        for m in _AMOUNT.finditer(s):
            v = _dollars(m.group(1), m.group(2))
            if v >= 50_000:  # per-person caps, claim totals and awards are smaller; funds aren't
                seen[v] += 1
                evidence.setdefault(v, s[:400])
    if not seen:
        return None
    v = max(seen, key=lambda a: (seen[a], a))
    return v, evidence[v]


def class_size(text: str) -> tuple[int, str] | None:
    counts: Counter[int] = Counter()
    evidence: dict[int, str] = {}
    for s in _sentences(text):
        for m in _CLASS.finditer(s):
            raw = m.group(1).lower()
            n = int(float(raw.replace("million", "").strip()) * 1e6) if "million" in raw else int(raw.replace(",", ""))
            if n >= 50:
                counts[n] += 1
                evidence.setdefault(n, s[:400])
    if not counts:
        return None
    n = max(counts, key=lambda k: (counts[k], k))
    return n, evidence[n]


def _excerpt(text: str, limit: int = 6000) -> str:
    """Sentences about the fund and the class, for the record body (and a reader's check)."""
    keep = [s for s in _sentences(text) if ("$" in s and _FUND.search(s)) or _CLASS.search(s)]
    out, n = [], 0
    for s in keep:
        if n + len(s) > limit:
            break
        out.append(s)
        n += len(s)
    return "\n".join(out)


_DECLARATION = re.compile(r"^\s*(?:declaration|affidavit)|\b(?:declaration|affidavit) of\b|\bresume\b|"
                          r"firm biography", re.I)


def _rank(desc: str) -> int:
    return next((i for i, rx in enumerate(_DOC_RANK) if rx.search(desc)), len(_DOC_RANK))


class CourtListener(Source):
    name = "courtlistener"
    description = "Data-breach class-action settlements (CourtListener RECAP)"
    lagged = True  # describes a breach that happened up to years earlier

    def available(self):
        return None if api_key("COURTLISTENER_API_KEY") else "no CourtListener API key ([keys] courtlistener in breachcomber.toml)"

    def _headers(self):
        return {"Authorization": f"Token {api_key('COURTLISTENER_API_KEY')}", "User-Agent": USER_AGENT}

    def _pdf_text(self, doc: dict) -> str:
        cache = CACHE_DIR / "courtlistener" / f"{doc['id']}.txt"
        if cache.exists():
            return cache.read_text()
        resp = http.get(STORAGE + doc["filepath_local"], min_interval=1, headers={"User-Agent": USER_AGENT},
                        follow_redirects=True, timeout=120)
        try:
            pages = PdfReader(io.BytesIO(resp.content)).pages[:MAX_PAGES]
            text = "\n".join(p.extract_text() or "" for p in pages)
        except Exception:  # malformed or scanned PDF: nothing to read
            text = ""
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(text)
        return text

    def _search(self, since: str | None):
        params = {"type": "r", "q": QUERY, "filed_after": START_DATE, "order_by": "entry_date_filed desc"}
        if since:
            params["q"] = f"{QUERY} AND entry_date_filed:[{since} TO *]"
        url = API + "search/"
        seen: set[int] = set()
        for _ in range(MAX_SEARCH_PAGES):
            data = http.get(url, min_interval=SEARCH_INTERVAL, headers=self._headers(), params=params,
                            timeout=60).json()
            fresh = [r for r in data["results"] if r["docket_id"] not in seen]
            # The cursor can cycle back over dockets already returned; a page of nothing new ends it.
            if not fresh:
                return
            seen.update(r["docket_id"] for r in fresh)
            yield from fresh
            url, params = data.get("next"), None  # the cursor URL carries the query
            if not url:
                return

    def fetch(self, since):
        for r in self._search(since):
            org = defendant(r["caseName"])
            if not org:
                continue
            # Counsel's declarations list their past settlements; they'd be read as this one's.
            docs = sorted((d for d in r["recap_documents"] if d.get("is_available") and d.get("filepath_local")
                           and not _DECLARATION.search(d["description"])),
                          key=lambda d: (_rank(d["description"]), d.get("entry_date_filed") or ""))[:DOCS_PER_DOCKET]
            texts = [(d, self._pdf_text(d)) for d in docs]
            if not is_breach_case(r["caseName"], [t for _, t in texts]):
                continue
            body = "\n\n".join(f"[{d['description'][:160]}]\n{_excerpt(t)}" for d, t in texts if t)
            yield RawRecord(
                source_key=str(r["docket_id"]),
                payload={
                    "case_name": r["caseName"], "court": r["court"], "docket_number": r["docketNumber"],
                    "date_filed": r["dateFiled"], "suit_nature": r.get("suitNature"),
                    "documents": [{"id": d["id"], "description": d["description"][:300],
                                   "entry_date_filed": d.get("entry_date_filed"),
                                   "url": "https://www.courtlistener.com" + d["absolute_url"]} for d, _ in texts],
                },
                org_name=org,
                # The complaint's filing date: the breach happened before it.
                reported_date=r["dateFiled"],
                url="https://www.courtlistener.com" + r["docket_absolute_url"],
                title=r["caseName"],
                body=body or None,
            )

    def extract(self, rec):
        facts = []
        # Skip any counsel declarations stored before they were excluded at fetch time.
        sections = re.split(r"\n\n(?=\[)", rec.body or "")
        text = "\n\n".join(sec for sec in sections if not _DECLARATION.search(sec[:200].lstrip("[")))
        if amt := settlement_amount(text):
            facts.append(structured("cost_usd", amt[0], 0.8, qualifier="settlement", evidence=amt[1]))
        if size := class_size(text):
            facts.append(structured("records_affected", size[0], 0.6, qualifier="global", evidence=size[1]))
        facts.append(structured("country", "US", 0.6))
        return facts

