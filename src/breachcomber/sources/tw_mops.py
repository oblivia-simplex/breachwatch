"""Taiwan MOPS material-information announcements (重大訊息) about cyber incidents.

Listed companies must post a material announcement when a significant
cybersecurity incident hits them (TWSE rules amended 2021; usually under
第26款). The announcements live on MOPS (公開資訊觀測站), but mopsov's
robots.txt disallows all crawlers and the TWSE/TPEx terms forbid automated
download except by methods they agree to. The method they offer is their
OpenAPI open data (政府資料開放授權條款, attribution required):

- TWSE   上市公司每日重大訊息  openapi.twse.com.tw/v1/opendata/t187ap04_L
- TPEx   上櫃公司每日重大訊息  www.tpex.org.tw/openapi/v1/mopsfin_t187ap04_O

Each feed holds only the latest trading day, so this source collects forward
from whenever it first runs and has no 2020 backfill: a day the pipeline
misses is lost. Company basic-info feeds (t187ap03_L, mopsfin_t187ap03_O)
give the English short name (英文簡稱 / Symbol) and website, stored with
each record because leak sites name victims in English or by domain.

Subjects matching cyber terms are kept. A subject that only mentions a
system outage or recovery, under 第26款 or with outage wording, is kept when
its text (說明) names an attack; when DeepSeek is available such borderline
announcements are instead put to it as a yes/no question, and the verdict is
stored in the payload. Only the public announcement text is sent.
Text stays in the original Chinese.
"""

import json
import logging
import re

from .. import db, http
from ..config import DEEPSEEK_BUDGET_USD, START_DATE
from ..models import RawRecord
from ..normalize import domain_of
from .base import Source, structured

log = logging.getLogger("breachcomber.tw_mops")

FEEDS = {
    "TWSE": ("https://openapi.twse.com.tw/v1/opendata/t187ap04_L",
             "https://openapi.twse.com.tw/v1/opendata/t187ap03_L"),
    "TPEx": ("https://www.tpex.org.tw/openapi/v1/mopsfin_t187ap04_O",
             "https://www.tpex.org.tw/openapi/v1/mopsfin_t187ap03_O"),
}
# A per-company page on MOPS for people to read the announcement history.
MOPS_HISTORY = "https://mops.twse.com.tw/mops/#/web/t05st01?companyId={code}"
ATTRIBUTION = "臺灣證券交易所 / 證券櫃檯買賣中心 OpenAPI，依政府資料開放授權條款釋出 (https://data.gov.tw/license)"

_CYBER = re.compile(
    r"資安|資通安全|資訊安全|網路安全事件|網絡安全|網路攻擊|網絡攻擊|網路異常攻擊|駭客|黑客|勒索|"
    r"惡意(?:程式|軟體|攻擊)|電腦病毒|病毒攻擊|遭.{0,8}(?:入侵|攻擊|加密)|未經授權.{0,6}(?:存取|登入)|"
    r"(?:個資|個人資料|客戶資料|會員資料|資料)\S{0,4}外洩|DDoS|阻斷服務|撞庫", re.I)
# Attack words that make a match certain even alongside the exclusions below.
_ATTACK = re.compile(r"攻擊|駭客|黑客|勒索|入侵|外洩|惡意|病毒|加密", re.I)
# Cyber words in subjects that aren't incidents: certifications, appointments,
# contracts won by security vendors, and warnings about scammers impersonating the company.
_NOT_INCIDENT = re.compile(
    r"認證|ISO|27001|資安長|資訊安全長|任命|聘任|委任|異動|合約|契約|得標|標案|簽訂|簽署|訂單|策略聯盟|"
    r"投資(?!人)|增資|併購|收購|說明會|論壇|保險|冒用|冒名|假冒|詐騙|投資群組", re.I)
# Subjects that may describe an incident without naming it (outage, recovery).
_OUTAGE = re.compile(r"(?:資訊|電腦|網路|IT|ERP)\s*系統|伺服器|系統\S{0,4}(?:異常|中斷|故障|恢復|復原)|官網|網站", re.I)
_CLAUSE_26 = re.compile(r"第\s*26\s*款")

JUDGE = """You read one material-information announcement (重大訊息) by a company listed in Taiwan.
Decide whether it discloses a cybersecurity incident affecting the company or its subsidiaries
(hacking, ransomware, malware, intrusion, DDoS, data leak, or an update/recovery notice about one).
Announcements about security certifications, contracts, appointments, scams impersonating the company,
or outages not caused by an attack are "no". Reply with JSON: {"cyber_incident": "yes" | "no", "reason": "<one short sentence>"}"""
JUDGE_CAP = 20  # DeepSeek calls per run


def roc_date(s) -> str | None:
    """'1151217' (ROC year 115) -> '2026-12-17'."""
    s = str(s or "").strip()
    if not (m := re.fullmatch(r"(\d{2,3})(\d{2})(\d{2})", s)):
        return None
    return f"{int(m[1]) + 1911:04d}-{m[2]}-{m[3]}"


def _clean(s) -> str:
    return (s or "").replace("　", " ").strip(" -－\r\n\t")


def _get(row: dict, *keys) -> str:
    """First present key; TWSE and TPEx name the same columns differently (and TWSE pads '主旨 ')."""
    for k in keys:
        if k in row:
            return row[k]
    return ""


def companies(rows: list[dict]) -> dict[str, dict]:
    """{code: names, website, industry} from a basic-info feed (either exchange's column names)."""
    out = {}
    for r in rows:
        code = _clean(_get(r, "公司代號", "SecuritiesCompanyCode"))
        site = _clean(_get(r, "網址", "WebAddress"))
        out[code] = {
            "zh_name": _clean(_get(r, "公司名稱", "CompanyName")),
            "zh_short": _clean(_get(r, "公司簡稱", "CompanyAbbreviation")),
            "en_name": re.sub(r"\s+", " ", _clean(_get(r, "英文簡稱", "Symbol"))) or None,
            "website": site or None,
            "domain": domain_of(site) if site else None,
            "industry": _clean(_get(r, "產業別", "SecuritiesIndustryCode")) or None,
        }
    return out


def classify(subject: str, clause: str, text: str) -> str | None:
    """'subject' (cyber terms in the subject), 'body' (borderline subject, attack named in the text) or None."""
    subject = re.sub(r"\s+", "", subject)
    if _CYBER.search(subject) and (_ATTACK.search(subject) or not _NOT_INCIDENT.search(subject)):
        return "subject"
    if (_CLAUSE_26.search(clause or "") or _OUTAGE.search(subject)) and not _NOT_INCIDENT.search(subject):
        if _CYBER.search(text or "") and _ATTACK.search(text or ""):
            return "body"
    return None


def parse(rows: list[dict], market: str, info: dict[str, dict], cutoff: str) -> list[dict]:
    """Announcements on/after `cutoff` that look like cyber-incident disclosures."""
    out = []
    for r in rows:
        subject = re.sub(r"\s*\n\s*", "", _clean(_get(r, "主旨", "主旨 ")))  # subjects wrap at ~40 chars
        clause = _clean(r.get("符合條款"))
        text = (r.get("說明") or "").replace("\r\n", "\n").strip()
        reported = roc_date(r.get("發言日期"))
        if not reported or reported < cutoff or not (match := classify(subject, clause, text)):
            continue
        code = _clean(_get(r, "公司代號", "SecuritiesCompanyCode"))
        out.append({
            "market": market, "code": code, "subject": subject, "clause": clause, "text": text,
            "reported": reported, "time": _clean(r.get("發言時間")), "event": roc_date(r.get("事實發生日")),
            "feed_name": _clean(_get(r, "公司名稱", "CompanyName")), "match": match,
            # "代子公司…公告": the parent files for a subsidiary, which is then the victim.
            "for_subsidiary": subject.startswith("代"),
            **info.get(code, {}),
        })
    return out


def org_name(a: dict) -> str:
    """'Compal (仁寶)': English first so normalize.org_key (ASCII only) gets a key; Chinese kept beside it."""
    zh = a.get("zh_short") or a.get("feed_name") or a.get("zh_name") or a["code"]
    return f"{a['en_name']} ({zh})" if a.get("en_name") else zh


def to_record(a: dict) -> RawRecord:
    zh = a.get("zh_short") or a.get("feed_name")
    return RawRecord(
        source_key=f"{a['code']}|{a['reported']}|{a['time']}",
        payload={**a, "attribution": ATTRIBUTION},
        org_name=org_name(a),
        org_domain=a.get("domain"),
        event_date=a["event"] if a.get("event") and a["event"] <= a["reported"] else None,
        reported_date=a["reported"],
        url=MOPS_HISTORY.format(code=a["code"]),
        title=f"{zh}（{a['code']}）重大訊息：{a['subject']}",
        body=a["text"],
    )


def _judge(a: dict) -> tuple[dict | None, dict]:
    """DeepSeek yes/no on one borderline announcement. Returns (verdict, usage)."""
    from ..enrich import deepseek
    text = json.dumps({"company": a.get("zh_name") or a.get("feed_name"), "subject": a["subject"],
                       "clause": a["clause"], "text": a["text"][:3000]}, ensure_ascii=False)
    body = {"model": deepseek.MODEL, "response_format": {"type": "json_object"}, "temperature": 0,
            "messages": [{"role": "system", "content": JUDGE}, {"role": "user", "content": text}]}
    data, err = deepseek._post(deepseek._http(), body)
    if err or not data:
        return None, {}
    u = data.get("usage", {})
    usage = {"calls": 1, "input_tokens": u.get("prompt_tokens", 0), "output_tokens": u.get("completion_tokens", 0)}
    try:
        verdict = json.loads(data["choices"][0]["message"]["content"])
    except (KeyError, ValueError):
        return None, usage
    return (verdict if verdict.get("cyber_incident") in ("yes", "no") else None), usage


def judge_borderline(found: list[dict], conn=None, cap: int = JUDGE_CAP) -> None:
    """Fill a["judge"] on 'body' matches: reuse a stored verdict, else ask DeepSeek within cap and budget.

    Runs before fetch yields anything: the pipeline's connection has nothing
    uncommitted then, so this one can write the usage ledger without waiting on it."""
    todo = [a for a in found if a["match"] == "body"]
    if not todo:
        return
    from collections import Counter

    from ..enrich import deepseek, llm
    own = conn is None
    conn = conn or db.connect()
    try:
        for a in todo:
            row = conn.execute("SELECT payload FROM source_records WHERE source = ? AND source_key = ?",
                               (TaiwanMOPS.name, to_record(a).source_key)).fetchone()
            if row and (prev := json.loads(row[0]).get("judge")):
                a["judge"] = prev
        pending = [a for a in todo if "judge" not in a][:cap]
        if not pending or deepseek.unavailable() or llm.spent(conn, "deepseek") >= DEEPSEEK_BUDGET_USD:
            return
        usage = Counter()
        for a in pending:
            verdict, u = _judge(a)
            usage.update(u)
            if verdict:
                a["judge"] = {**verdict, "model": deepseek.MODEL}
        if usage["calls"]:
            llm.record_usage(conn, usage, "tw_mops_filter", model=deepseek.MODEL)
    finally:
        if own:
            conn.close()


def keep(a: dict) -> bool:
    """Subject matches always; body matches unless DeepSeek said no."""
    return a["match"] == "subject" or (a.get("judge") or {}).get("cyber_incident") != "no"


# TWSE/TPEx industry codes (產業別); electronics hardware counts as manufacturing, as SIC 3xxx does.
_SECTORS = {
    "14": "construction_real_estate", "15": "transportation", "16": "hospitality", "17": "finance",
    "18": "retail", "22": "healthcare", "23": "energy", "27": "telecom", "30": "technology",
    "32": "media", "34": "retail", "35": "energy", "36": "technology",
    **{c: "manufacturing" for c in ("01", "02", "03", "04", "05", "06", "08", "09", "10", "11", "12",
                                    "21", "24", "25", "26", "28", "31")},
}


def _json(url: str) -> list[dict]:
    resp = http.get(url, min_interval=3)
    try:
        return resp.json()
    except ValueError:
        # TWSE's firewall answers some requests with an HTML "因為安全性考量" page and status 200.
        raise RuntimeError(f"tw_mops: non-JSON response from {url}: {resp.text[:80]!r}") from None


class TaiwanMOPS(Source):
    name = "tw_mops"
    description = "Taiwan TWSE/TPEx material announcements (重大訊息) of cyber incidents, via OpenAPI daily feeds"
    narrative = True

    def fetch(self, since):
        cutoff = since or START_DATE
        found = []
        for market, (news_url, info_url) in FEEDS.items():
            info = companies(_json(info_url))
            found += parse(_json(news_url), market, info, cutoff)
        judge_borderline(found)
        for a in found:
            if keep(a):
                yield to_record(a)

    def extract(self, rec):
        p = rec.payload
        ev = f"{p['market']}-listed company {p['code']}"
        facts = [structured("country", "TW", 0.7, evidence=ev)]
        if sector := _SECTORS.get(p.get("industry") or ""):
            facts.append(structured("sector", sector, 0.7, evidence=f"{p['market']} industry code {p['industry']}"))
        return facts
