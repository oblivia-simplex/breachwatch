import json

import httpx
import pytest

from breachcomber.enrich import deepseek, llm

VALID = {
    "is_breach_report": True, "victim_org": "Acme", "victim_country": "US", "sector": "retail",
    "attack_type": "ransomware", "initial_access": "phishing", "initial_access_evidence": "a phishing email",
    "cves": [], "ai_involvement": "none_reported", "ai_evidence": "", "threat_actors": ["Akira"],
    "records_affected": 1200, "records_scope": "global", "cost_usd": None, "cost_kind": "none",
    "summary": "Acme was hit.",
}


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def _reply(content, finish="stop", usage=None):
    return httpx.Response(200, json={
        "choices": [{"finish_reason": finish, "message": {"content": content}}],
        "usage": usage or {"prompt_cache_hit_tokens": 1000, "prompt_cache_miss_tokens": 500, "completion_tokens": 200},
    })


@pytest.fixture(autouse=True)
def fake_key(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")


def test_extract_valid_and_costed():
    sent = {}

    def handler(request):
        sent.update(json.loads(request.content))
        assert request.headers["Authorization"] == "Bearer test-key"
        return _reply(json.dumps(VALID))

    r = deepseek.extract_detailed("Acme breach text", client=_client(handler))
    assert r.error is None and isinstance(r.extraction, llm.Extraction)
    assert r.extraction.threat_actors == ["Akira"]
    assert sent["thinking"] == {"type": "disabled"}
    assert sent["response_format"] == {"type": "json_object"}
    assert "json" in sent["messages"][0]["content"].lower()
    # Only the record text goes in the user turn.
    assert sent["messages"][1]["content"] == "Acme breach text"
    assert r.cost_usd == pytest.approx((1000 * 0.006 + 500 * 0.30 + 200 * 1.20) / 1e6)


@pytest.mark.parametrize("response,error", [
    (_reply(json.dumps(VALID | {"records_affected": "lots"})), "schema"),
    (_reply("   "), "empty content"),
    (_reply("{", finish="length"), "finish_reason=length"),
    (httpx.Response(401, json={"error": "bad key"}), "request failed"),
])
def test_extract_failures_are_reported_not_raised(response, error, monkeypatch):
    r = deepseek.extract_detailed("text", client=_client(lambda request: response))
    assert r.extraction is None and r.error.startswith(error)
    assert "test-key" not in r.error


def test_prompt_lists_every_enum():
    for field in ("sector", "attack_type", "initial_access", "ai_involvement", "cost_kind", "third_party"):
        assert field in deepseek.PROMPT


def test_retries_on_429_then_succeeds(monkeypatch):
    monkeypatch.setattr(deepseek.time, "sleep", lambda s: None)
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(429) if len(calls) < 3 else _reply(json.dumps(VALID))

    r = deepseek.extract_detailed("text", client=_client(handler))
    assert r.extraction is not None and len(calls) == 3


def test_gives_up_after_retries(monkeypatch):
    monkeypatch.setattr(deepseek.time, "sleep", lambda s: None)
    r = deepseek.extract_detailed("text", client=_client(lambda request: httpx.Response(503)))
    assert r.extraction is None and "503" in r.error


def test_public_extract_interface(monkeypatch):
    monkeypatch.setattr(deepseek, "_http", lambda: _client(lambda request: _reply(json.dumps(VALID))))
    extraction, usage = deepseek.extract("text")
    assert isinstance(extraction, llm.Extraction)
    assert usage == {"input_tokens": 1500, "output_tokens": 200}
    monkeypatch.setattr(deepseek, "_http", lambda: _client(lambda request: _reply("{}")))
    assert deepseek.extract("text") == (None, {"input_tokens": 1500, "output_tokens": 200})


def test_prices_table():
    assert deepseek.MODEL in deepseek.PRICES
    inp, out = deepseek.PRICES[deepseek.MODEL]
    assert 0 < inp < out


def test_out_of_list_category_maps_to_fallback(monkeypatch):
    """JSON mode isn't schema-constrained: an unknown category degrades to the field's default."""
    reply = _reply(json.dumps(VALID | {"sector": "telecommunications", "attack_type": "hacktivism"}))
    r = deepseek.extract_detailed("Acme breach text", client=_client(lambda request: reply))
    assert r.extraction is not None
    assert (r.extraction.sector, r.extraction.attack_type) == ("other", "other")
