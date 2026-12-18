import json

import httpx
import pytest

from breachcomber.enrich import local_llm


class FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=None, response=None)


def _completion(content, finish="stop"):
    return {"choices": [{"finish_reason": finish, "message": {"content": content}}]}


def test_extract_sends_schema_and_disables_thinking(monkeypatch):
    sent = {}

    def fake_post(url, json, timeout):
        sent.update(json)
        return FakeResponse(_completion('{"is_breach_report": true, "victim_org": "Acme"}'))

    monkeypatch.setattr(local_llm.httpx, "post", fake_post)
    out = local_llm.extract("text", "sys", local_llm.TRIAGE_SCHEMA)
    assert out == {"is_breach_report": True, "victim_org": "Acme"}
    assert sent["response_format"]["json_schema"]["schema"] == local_llm.TRIAGE_SCHEMA
    assert sent["chat_template_kwargs"] == {"enable_thinking": False}
    assert sent["temperature"] == 0


@pytest.mark.parametrize("response", [
    FakeResponse(_completion('{"is_breach_report": true', finish="length")),  # truncated
    FakeResponse(_completion("not json")),
    FakeResponse({}, status=500),
])
def test_extract_returns_none_on_failure(monkeypatch, response):
    monkeypatch.setattr(local_llm.httpx, "post", lambda *a, **k: response)
    assert local_llm.extract("text", "sys", local_llm.TRIAGE_SCHEMA) is None


def test_triage(monkeypatch):
    monkeypatch.setattr(local_llm.httpx, "post", lambda *a, **k: FakeResponse(
        _completion(json.dumps({"is_breach_report": False, "victim_org": "  "}))))
    assert local_llm.triage("text") == (False, "")


def test_unavailable(monkeypatch):
    monkeypatch.setattr(local_llm.httpx, "get", lambda *a, **k: FakeResponse({"data": [{"id": "bonsai"}]}))
    assert local_llm.unavailable() is None
    monkeypatch.setattr(local_llm.httpx, "get", lambda *a, **k: FakeResponse({"data": [{"id": "other"}]}))
    assert "not served" in local_llm.unavailable()

    def refuse(*a, **k):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(local_llm.httpx, "get", refuse)
    assert "not reachable" in local_llm.unavailable()
