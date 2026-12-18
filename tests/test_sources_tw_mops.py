import json
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from breachcomber.sources import tw_mops
from breachcomber.sources.tw_mops import TaiwanMOPS, classify, companies, parse, roc_date

FIX = Path(__file__).parent / "fixtures" / "tw_mops"


def load(name):
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


def twse():
    return parse(load("twse_news"), "TWSE", companies(load("twse_info")), "2020-01-01")


@pytest.fixture
def offline(monkeypatch):
    """Serve the saved OpenAPI feeds; fail if DeepSeek or the database is touched."""
    pages = {url: load(name) for (news, info), market in zip(tw_mops.FEEDS.values(), ("twse", "tpex"))
             for url, name in ((news, f"{market}_news"), (info, f"{market}_info"))}
    monkeypatch.setattr(tw_mops.http, "get", lambda url, **kw: SimpleNamespace(json=lambda: pages[url], text=""))
    monkeypatch.setattr(tw_mops, "judge_borderline", lambda found: None)
    return pages


def test_roc_date():
    assert roc_date("1151217") == "2026-12-17"
    assert roc_date("1090101") == "2020-01-01"
    assert roc_date("") is None and roc_date("115/12/17") is None


@pytest.mark.parametrize("subject,clause,want", [
    ("公告本公司發生資通安全事件", "第26款", "subject"),
    ("公司部分資訊系統遭受網路攻擊", "第26款", "subject"),
    ("本公司遭受駭客攻擊", "第51款", "subject"),
    ("說明本公司線上活動平台委外服務廠商資安事件", "第26款", "subject"),
    ("代子公司公告部分客戶個資外洩", "第51款", "subject"),
    # Cyber words that aren't incidents.
    ("代子公司凱基證券所屬之凱基期貨股份有限公司公告資訊安全長異動", "第8款", None),
    ("本公司取得ISO 27001資訊安全管理系統認證", "第51款", None),
    ("本公司資安服務得標公告", "第51款", None),
    ("提醒投資人注意不法集團冒用本公司名義之網路詐騙", "第51款", None),
    ("公告本公司受高雄市政府工務局裁罰事宜", "第26款", None),
])
def test_classify_subjects(subject, clause, want):
    assert classify(subject, clause, "") == want


def test_classify_reads_text_only_for_borderline_subjects():
    hacked = "2.發生緣由:本公司發現部分資訊系統遭受駭客網路攻擊。"
    assert classify("本公司資訊系統已恢復正常運作", "第51款", hacked) == "body"
    assert classify("公告本公司重大災害", "第26款", hacked) == "body"
    assert classify("本公司資訊系統已恢復正常運作", "第51款", "機房停電，已恢復。") is None
    assert classify("公告本公司召開法人說明會相關資訊", "第12款", hacked) is None


def test_parse_saved_feeds():
    found = twse()
    # The fixture holds five real cyber announcements among unrelated ones.
    assert sorted((a["code"], a["reported"]) for a in found) == [
        ("1760", "2026-12-14"), ("2207", "2026-12-17"), ("2371", "2026-12-17"),
        ("2618", "2026-09-15"), ("2645", "2026-09-15")]
    eva = next(a for a in found if a["code"] == "2618")
    assert eva["en_name"] == "EVAAIR" and eva["domain"] == "evaair.com" and eva["market"] == "TWSE"
    assert tw_mops.org_name(eva) == "EVAAIR (長榮航)"
    assert parse(load("twse_news"), "TWSE", {}, "2026-10-01")[0]["reported"] >= "2026-10-01"


def test_fetch_builds_records(offline):
    recs = {r.org_name: r for r in TaiwanMOPS().fetch(None)}
    assert Counter(r.payload["market"] for r in recs.values()) == {"TWSE": 5, "TPEx": 1}
    hotai = recs["HOTAI MOTOR (和泰車)"]
    assert hotai.reported_date == "2026-12-17" and hotai.event_date == "2026-12-17"
    assert hotai.title == "和泰車（2207）重大訊息：說明本公司線上活動平台委外服務廠商資安事件"
    assert "約3,117筆" in hotai.body and hotai.org_domain
    assert hotai.source_key == "2207|2026-12-17|" + hotai.payload["time"]
    assert hotai.url.endswith("companyId=2207")
    kham = next(r for r in recs.values() if r.payload["code"] == "6596")
    assert kham.payload["market"] == "TPEx" and kham.payload["en_name"]


def test_extract_country_and_sector(offline):
    src = TaiwanMOPS()
    recs = {r.payload["code"]: r for r in src.fetch(None)}
    facts = {(f.field, f.value) for f in src.extract(recs["2618"])}
    assert ("country", "TW") in facts and ("sector", "transportation") in facts


def test_borderline_kept_unless_judged_no():
    a = {"match": "body"}
    assert tw_mops.keep(a) and tw_mops.keep({"match": "subject"})
    assert not tw_mops.keep({"match": "body", "judge": {"cyber_incident": "no"}})


def test_judge_reuses_stored_verdict_and_records_spend(monkeypatch, tmp_path):
    from breachcomber import db
    from breachcomber.enrich import deepseek, llm

    conn = db.connect(tmp_path / "t.db")
    a = {"match": "body", "code": "9999", "reported": "2026-12-01", "time": "90000", "event": None,
         "subject": "本公司資訊系統已恢復正常運作", "clause": "第51款", "text": "遭受駭客攻擊", "feed_name": "測試"}
    b = {**a, "code": "8888"}
    stored = tw_mops.to_record({**a, "judge": {"cyber_incident": "no", "reason": "x"}})
    db.upsert_record(conn, "tw_mops", stored)
    calls = []

    def post(http, body):
        calls.append(body)
        return {"choices": [{"message": {"content": '{"cyber_incident": "yes", "reason": "hack"}'}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 10}}, None

    monkeypatch.setattr(deepseek, "unavailable", lambda: None)
    monkeypatch.setattr(deepseek, "_post", post)
    tw_mops.judge_borderline([a, b], conn)
    assert a["judge"]["cyber_incident"] == "no"  # from the stored payload, not re-asked
    assert b["judge"]["cyber_incident"] == "yes" and len(calls) == 1
    assert "遭受駭客攻擊" in calls[0]["messages"][1]["content"]
    assert llm.spent(conn, "deepseek") > 0
