import httpx
import pytest

from breachcomber import http


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080/", "http://localhost/", "http://169.254.169.254/latest/",
                                 "http://10.0.0.5/", "http://[::1]/"])
def test_non_public_destinations_are_refused(url):
    with pytest.raises(http.BlockedDestination):
        http._public_only(httpx.Request("GET", url))


def test_public_destination_allowed(monkeypatch):
    monkeypatch.setattr(http.socket, "getaddrinfo", lambda *a, **k: [(None, None, None, None, ("93.184.216.34", 443))])
    http._public_only(httpx.Request("GET", "https://example.org/"))


def test_body_size_cap(monkeypatch):
    monkeypatch.setattr(http, "MAX_BYTES", 10)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=b"x" * 50))
    monkeypatch.setattr(http, "_client", httpx.Client(transport=transport))
    with pytest.raises(httpx.HTTPError):
        http._fetch("https://example.org/")
    monkeypatch.setattr(http, "MAX_BYTES", 100)
    assert http._fetch("https://example.org/").content == b"x" * 50
