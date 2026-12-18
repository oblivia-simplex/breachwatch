"""Shared HTTP client with retries, polite rate limiting and guards for untrusted URLs.

Many URLs come from third parties (GDELT article links, RSS entries, links in state
portals), so every request, including each redirect hop, must resolve to a public
internet address (no localhost, private networks or cloud metadata), and bodies are
read with a size cap.
"""

import ipaddress
import socket
import time

import httpx

from .config import USER_AGENT

_client: httpx.Client | None = None
_last_request: dict[str, float] = {}


MAX_BYTES = 25 * 1024 * 1024


class BlockedDestination(httpx.TransportError):
    """A URL that resolves to a non-public address."""


def _public_only(request: httpx.Request) -> None:
    """Event hook: refuse requests (and redirect hops) to non-global addresses."""
    host = request.url.host
    try:
        infos = socket.getaddrinfo(host, request.url.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return  # unresolvable: let the connection attempt fail normally
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            raise BlockedDestination(f"refusing non-public destination {host} ({ip})", request=request)


def client() -> httpx.Client:
    global _client
    if _client is None:
        _client = httpx.Client(
            headers={"User-Agent": USER_AGENT},
            timeout=httpx.Timeout(60.0, connect=15.0),
            follow_redirects=True,
            event_hooks={"request": [_public_only]},
        )
    return _client


def _fetch(url: str, **kwargs) -> httpx.Response:
    """GET with the body read in full but no further than MAX_BYTES."""
    follow = kwargs.pop("follow_redirects", True)
    c = client()
    resp = c.send(c.build_request("GET", url, **kwargs), stream=True, follow_redirects=follow)
    try:
        declared = int(resp.headers.get("Content-Length") or 0)
        if declared > MAX_BYTES:
            raise httpx.HTTPError(f"response too large ({declared} bytes): {url}")
        chunks, size = [], 0
        for chunk in resp.iter_bytes():
            size += len(chunk)
            if size > MAX_BYTES:
                raise httpx.HTTPError(f"response exceeds {MAX_BYTES} bytes: {url}")
            chunks.append(chunk)
    finally:
        resp.close()
    # iter_bytes() already decompressed the body, so drop the encoding headers.
    headers = [(k, v) for k, v in resp.headers.multi_items() if k.lower() not in ("content-encoding", "content-length")]
    return httpx.Response(resp.status_code, headers=headers, content=b"".join(chunks), request=resp.request)


MAX_RETRY_WAIT = 300  # seconds


def get(url: str, *, min_interval: float = 1.0, retries: int = 4, **kwargs) -> httpx.Response:
    """GET with per-host spacing of `min_interval` seconds and backoff on 429/5xx."""
    host = httpx.URL(url).host
    for attempt in range(retries + 1):
        wait = _last_request.get(host, 0) + min_interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_request[host] = time.monotonic()
        try:
            resp = _fetch(url, **kwargs)
        except BlockedDestination:
            raise
        except httpx.TransportError:
            if attempt == retries:
                raise
            time.sleep(2**attempt)
            continue
        if resp.status_code == 429 or resp.status_code >= 500:
            if attempt == retries:
                resp.raise_for_status()
            retry_after = resp.headers.get("Retry-After", "")
            wait = float(retry_after) if retry_after.isdigit() else 2 ** (attempt + 1)
            if wait > MAX_RETRY_WAIT:
                # A daily quota (CourtListener: "available in 57049 seconds"): fail this run
                # rather than sleep for hours holding the pipeline.
                resp.raise_for_status()
            time.sleep(wait)
            continue
        resp.raise_for_status()
        return resp
    raise RuntimeError("unreachable")
