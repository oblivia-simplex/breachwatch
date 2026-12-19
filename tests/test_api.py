import os
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_path = tmp_path_factory.mktemp("db") / "fixture.db"
    # config reads BREACHCOMBER_DB at import; api reads config.DB_PATH per request.
    os.environ["BREACHCOMBER_DB"] = str(db_path)
    sys.path.insert(0, str(FIXTURES))
    from make_fixture_db import build

    from breachcomber import config

    config.DB_PATH = db_path
    build(db_path)

    from fastapi.testclient import TestClient

    from breachcomber.api import app

    return TestClient(app)


def test_stats_totals_and_breakdowns(client):
    s = client.get("/api/stats").json()
    t = s["totals"]
    assert t["incidents"] == 60
    assert t["with_initial_access"] <= t["incidents"]
    assert sum(r["incidents"] for r in s["initial_access"]) == 60
    assert sum(r["incidents"] for r in s["country"]) == 60
    assert sum(r["incidents"] for r in s["monthly"]) == 60
    assert {r["key"] for r in s["ai_involvement"]} <= {"none_reported", "suspected", "confirmed"}
    vuln = next((r["incidents"] for r in s["initial_access"] if r["key"] == "vuln_exploit"), 0)
    assert sum(r["incidents"] for r in s["exploit_timing"]) == vuln
    assert s["threat_actors"] and all("key" in r for r in s["threat_actors"])


def test_stats_filters(client):
    all_ = client.get("/api/stats").json()["totals"]["incidents"]
    us = client.get("/api/stats", params={"country": "US"}).json()
    assert 0 < us["totals"]["incidents"] < all_
    assert [r["key"] for r in us["country"]] == ["US"]
    unknown = client.get("/api/stats", params={"country": "unknown"}).json()
    assert [r["key"] for r in unknown["country"]] == ["unknown"]
    multi = client.get("/api/stats", params={"country": "US,GB"}).json()
    assert {r["key"] for r in multi["country"]} <= {"US", "GB"}
    dated = client.get("/api/stats", params={"from": "2024-01-01", "to": "2024-12-31"}).json()
    assert all(r["month"].startswith("2024") for r in dated["monthly"])


def test_actor_filter_uses_json_each(client):
    s = client.get("/api/stats", params={"actor": "lockbit"}).json()
    assert s["totals"]["incidents"] > 0
    assert s["totals"]["with_actor"] == s["totals"]["incidents"]
    items = client.get("/api/incidents", params={"actor": "LockBit", "limit": 500}).json()["items"]
    assert items and all("LockBit" in i["threat_actors"] for i in items)


def test_incidents_pagination_sort_and_decoding(client):
    page = client.get("/api/incidents", params={"limit": 10, "offset": 0, "sort": "records"}).json()
    assert page["total"] == 60 and len(page["items"]) == 10
    recs = [i["records_affected"] for i in page["items"] if i["records_affected"] is not None]
    assert recs == sorted(recs, reverse=True)
    assert isinstance(page["items"][0]["sources"], list)
    page2 = client.get("/api/incidents", params={"limit": 10, "offset": 10, "sort": "records"}).json()
    assert {i["id"] for i in page["items"]}.isdisjoint(i["id"] for i in page2["items"])
    asc = client.get("/api/incidents", params={"sort": "org", "order": "asc", "limit": 500}).json()["items"]
    names = [i["org_name"].lower() for i in asc]
    assert names == sorted(names)
    assert client.get("/api/incidents", params={"sort": "bogus"}).status_code == 400


def test_search_and_access_filters(client):
    items = client.get("/api/incidents", params={"q": "Woodgrove", "limit": 500}).json()["items"]
    assert items and all("Woodgrove" in i["org_name"] for i in items)
    vuln = client.get("/api/incidents", params={"initial_access": "vuln_exploit", "limit": 500}).json()["items"]
    assert all(i["initial_access"] == "vuln_exploit" for i in vuln)
    unk = client.get("/api/incidents", params={"initial_access": "unknown", "limit": 500}).json()["items"]
    assert unk and all(i["initial_access"] in (None, "unknown") for i in unk)


def test_incident_detail_provenance(client):
    first = client.get("/api/incidents", params={"limit": 1}).json()["items"][0]
    d = client.get(f"/api/incidents/{first['id']}").json()
    assert d["incident"]["id"] == first["id"]
    assert len(d["source_records"]) == first["source_count"]
    for rec in d["source_records"]:
        assert {"source", "url", "facts"} <= rec.keys()
        for fact in rec["facts"]:
            assert {"field", "value", "method", "confidence"} <= fact.keys()
    assert client.get("/api/incidents/nope").status_code == 404


def test_actors_and_meta(client):
    actors = client.get("/api/actors").json()
    lockbit = next(a for a in actors if a["canonical"] == "LockBit")
    assert lockbit["kind"] == "ransomware" and "lockbit3" in lockbit["aliases"]
    assert any(a["kind"] is None for a in actors)  # named on incidents, not in catalogue
    meta = client.get("/api/meta").json()
    assert "phishing" in meta["taxonomy"]["initial_access"]
    runs = {r["task"]: r for r in meta["runs"]}
    assert runs["ingest:hibp"]["last_success"]
    assert runs["ingest:ca_ag"]["last_success"] is None and runs["ingest:ca_ag"]["last_status"] == "error"
    assert meta["last_update"]


def test_monthly_leak_split_and_coverage(client):
    monthly = client.get("/api/stats").json()["monthly"]
    assert all(0 <= m["leak_only"] <= m["incidents"] for m in monthly)
    rows = client.get("/api/coverage").json()
    assert rows and {"source", "year", "records"} <= rows[0].keys()


def test_ai_operations_endpoint(client):
    resp = client.get("/api/ai-operations", params={"from": "2020-01-01"})
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_vulns_endpoints_empty_ok(client):
    s = client.get("/api/vulns/summary").json()
    assert s["years"] == [] and "catalogs" in s
    assert client.get("/api/vulns", params={"timing": "zero_day"}).json() == []
    assert client.get("/api/vulns", params={"timing": "bogus"}).status_code == 422


def test_third_party_stats_and_context(client):
    s = client.get("/api/stats").json()
    assert "with_third_party" in s["totals"] and isinstance(s["third_party_yearly"], list)
    assert client.get("/api/stats", params={"third_party": "vendor_breach", "campaign": "none"}).status_code == 200
    ctx = client.get("/api/supply-chain/context").json()
    assert {"series", "campaigns"} <= ctx.keys() and ctx["campaigns"]


def test_uk_base_rates_shape(client):
    r = client.get("/api/uk-base-rates", params={"from": "2020-01-01", "to": "2026-12-15"})
    assert r.status_code == 200
    body = r.json()
    assert body["categories"][0] == "phishing" and isinstance(body["quarters"], list)
    assert body["url"].startswith("https://ico.org.uk/")


def test_daily_series_and_new_breakdowns(client):
    s = client.get("/api/stats").json()
    assert sum(d["incidents"] for d in s["daily"]) == sum(m["incidents"] for m in s["monthly"])
    assert all(d["ai"] >= d["ai_centaur"] + d["ai_agent_led"] + d["ai_autonomous"] + d["ai_rogue_agent"] for d in s["daily"])
    for k in ("ai_autonomy", "ai_roles", "ai_tools", "state_link", "origin"):
        assert isinstance(s[k], list)
    # Grouping over json_each must group by the value, not json_each's own "key" column.
    keys = [r["key"] for r in s["exploit_timing_cves"]]
    assert len(keys) == len(set(keys))


def test_attribution_endpoint(client):
    a = client.get("/api/attribution").json()
    assert a["totals"]["attributed"] <= a["totals"]["incidents"]
    keys = [r["key"] for r in a["attributor_countries"]]
    assert len(keys) == len(set(keys))
    assert sum(f["incidents"] for f in a["flows"]) <= a["totals"]["attributed"]
    for q in ("state=state_sponsored,state_affiliated", "origin=unknown", "ai_role=intrusion_ops", "ai_tool=Cairn",
              "ai_autonomy=centaur"):
        assert client.get(f"/api/stats?{q}").status_code == 200


def test_malformed_input_is_rejected_not_500(client):
    # Each of these used to raise inside the handler (empty IN (), integer overflow, int() on a non-date).
    for url in ("/api/incidents?country=,", "/api/incidents?third_party=,", "/api/incidents?campaign=,",
                "/api/stats?actor=,,"):
        assert client.get(url).status_code == 200, url
    for url in ("/api/incidents?offset=99999999999999999999", "/api/vulns/summary?from=abcd",
                "/api/uk-base-rates?from=x", "/api/stats?from=2020-13", "/api/stats?q=" + "a" * 101):
        assert client.get(url).status_code == 422, url


def test_security_and_cache_headers(client):
    r = client.get("/api/meta")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"].startswith("public")
    a = client.get("/api/stats?country=US").json()
    assert client.get("/api/stats?country=US").json() == a  # served from the cache the second time


def _pack(client, part):
    import json
    import lzma

    res = client.get(f"/api/snapshot/{part}")
    assert res.status_code == 200
    return json.loads(lzma.decompress(res.content))


def test_snapshot_core_pack_rebuilds_every_incident(client):
    from breachcomber import offline

    core = _pack(client, "core")
    cols = core["cols"]
    ids = {i["id"] for i in client.get("/api/incidents?limit=500").json()["items"]}
    assert len(cols["id"]) == len(ids) == 60
    # Ids left out are recomputed from the organization and leak-site group.
    rebuilt = {i or offline.leak_id(org, group) for i, org, group in zip(cols["id"], cols["org_name"], cols["leak"])}
    assert rebuilt == ids
    assert all(isinstance(v, list) for v in cols["threat_actors"])
    assert core["static"]["meta"]["snapshot"] is True
    assert {"actors", "coverage", "ai_ops", "claims"} <= set(core["static"])


def test_snapshot_details_pack_matches_detail_endpoint(client):
    from breachcomber import offline

    core, d = _pack(client, "core"), _pack(client, "details")
    n = sum(count for _, count in d["runs"])
    assert n == len(d["rec"]["inc"]) == len(d["rec"]["shape"])
    assert sum(len(d["shapes"][s]) for s in d["rec"]["shape"]) == len(d["refs"]) == sum(len(v) for v in d["values"])
    assert d["refs"].count(1) == len(d["ev"])
    # Walk the pack the way the page does and compare one incident's facts with the API.
    cols = core["cols"]
    ids = [i or offline.leak_id(o, g) for i, o, g in zip(cols["id"], cols["org_name"], cols["leak"])]
    mine: dict[str, list] = {}
    rec = inc = fact = fresh = 0
    taken = [0] * len(d["fields"])
    for source, count in d["runs"]:
        for _ in range(count):
            inc += d["rec"]["inc"][rec]
            for kind in d["shapes"][d["rec"]["shape"][rec]]:
                field, method, confidence, _ = d["kinds"][kind]
                ref = d["refs"][fact]
                text = None if ref == 0 else d["shared"][-ref - 1] if ref < 0 else d["ev"][fresh if ref == 1 else fresh - (ref - 1)]
                fresh += ref == 1
                if text and cols["org_name"][inc]:
                    text = text.replace(offline.ORG, cols["org_name"][inc], 1)
                mine.setdefault(ids[inc], []).append(
                    (source, d["fields"][field], d["values"][field][taken[field]], d["methods"][method], confidence / 1000, text))
                taken[field] += 1
                fact += 1
            rec += 1
    checked = 0
    for incident_id in ids[:20]:
        detail = client.get(f"/api/incidents/{incident_id}").json()
        theirs = [(r["source"], f["field"], f["value"], f["method"], round(f["confidence"], 3), f["evidence"] or None)
                  for r in detail["source_records"] for f in r["facts"] if f["field"] in offline.FACT_FIELDS]
        assert sorted(mine.get(incident_id, []), key=repr) == sorted(theirs, key=repr)
        checked += len(theirs)
    assert checked


def test_snapshot_is_off_on_public_deployments(client, monkeypatch):
    from breachcomber import config

    monkeypatch.setattr(config, "PUBLIC", True)
    assert client.get("/api/snapshot/core").status_code == 404
    assert client.get("/api/meta").json()["snapshot"] is False
