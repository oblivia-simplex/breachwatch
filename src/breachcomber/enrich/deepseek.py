"""DeepSeek client: the default extractor for narrative records.

Uses the same system prompt, schema and Extraction model as enrich/llm.py so
its output goes through llm.to_facts() unchanged. DeepSeek's JSON mode
guarantees valid JSON but not the schema, so every answer is validated and an
invalid one returns None rather than being repaired. Only the record's own
public text (title + body) is sent.
"""

import json
import logging
import os
import threading
import time
from dataclasses import dataclass

import httpx
from pydantic import ValidationError

from ..config import DEEPSEEK_MODEL, api_key
from .llm import MAX_CHARS, SCHEMA, SYSTEM, Extraction

log = logging.getLogger("breachcomber.deepseek")

BASE_URL = "https://api.deepseek.com"
MODEL = DEEPSEEK_MODEL

# USD per 1M (input, output) tokens at peak rates, from
# api-docs.deepseek.com/quick_start/pricing (read 2026-12-15). Input is the
# cache-miss price. Cache hits ($0.006 / $0.044 per 1M) and off-peak hours (half
# price) are cheaper, so costs computed from these prices are upper bounds:
# extract() reports all prompt tokens as input, hit or miss.
PRICES: dict[str, tuple[float, float]] = {
    "deepseek-flash": (0.30, 1.20),
    "deepseek-v4-pro": (1.32, 3.96),
}
CACHE_HIT_PRICES = {"deepseek-flash": 0.006, "deepseek-v4-pro": 0.044}

TIMEOUT = httpx.Timeout(120.0, connect=15.0)
RETRIES = 4

# JSON mode needs the word "json" and an example of the shape in the prompt; the
# schema itself isn't enforced, so the allowed enum values are spelled out.
_EXAMPLE = {k: ([] if v.get("type") == "array" else None if isinstance(v.get("type"), list)
                else False if v.get("type") == "boolean" else v.get("enum", [""])[0])
            for k, v in SCHEMA["properties"].items()}
_ENUMS = "\n".join(f"- {k}: one of {json.dumps(v['enum'])}" for k, v in SCHEMA["properties"].items() if "enum" in v)
PROMPT = (SYSTEM + "\n\nReply with a single JSON object with exactly these keys (values shown are placeholders):\n"
          + json.dumps(_EXAMPLE, indent=1)
          + "\n\nThese fields must use exactly one of the listed values:\n" + _ENUMS
          + "\nrecords_affected is an integer or null; cost_usd is a number or null.")

_client: httpx.Client | None = None
_client_lock = threading.Lock()
_unreachable: str | None = None
_checked = False


def _http() -> httpx.Client:
    """One pooled client shared by all threads (httpx.Client is thread-safe)."""
    global _client
    with _client_lock:
        if _client is None:
            _client = httpx.Client(timeout=TIMEOUT, limits=httpx.Limits(max_connections=16))
        return _client


def _headers() -> dict:
    return {"Authorization": f"Bearer {api_key('DEEPSEEK_API_KEY')}"}


def unavailable() -> str | None:
    """Why DeepSeek can't be used right now, or None. Reachability is checked once per process."""
    global _unreachable, _checked
    if not api_key("DEEPSEEK_API_KEY"):
        return "no DeepSeek key (DEEPSEEK_API_KEY or .api-keys/deepseek-api-key)"
    with _client_lock:
        checked = _checked
    if not checked:
        try:
            _http().get(f"{BASE_URL}/models", headers=_headers(), timeout=15).raise_for_status()
            reason = None
        except httpx.HTTPError as e:
            status = getattr(getattr(e, "response", None), "status_code", None)
            reason = f"DeepSeek API unreachable ({e.__class__.__name__}{f' {status}' if status else ''})"
        with _client_lock:
            _unreachable, _checked = reason, True
    return _unreachable


@dataclass
class Result:
    extraction: Extraction | None
    error: str | None
    prompt_cache_hit: int = 0
    prompt_cache_miss: int = 0
    completion: int = 0
    seconds: float = 0.0

    @property
    def cost_usd(self) -> float:
        """Cost at peak rates, with cache hits at the cache-hit price."""
        inp, out = PRICES.get(MODEL, PRICES["deepseek-flash"])
        hit = CACHE_HIT_PRICES.get(MODEL, CACHE_HIT_PRICES["deepseek-flash"])
        return (self.prompt_cache_hit * hit + self.prompt_cache_miss * inp + self.completion * out) / 1e6


def _post(http: httpx.Client, body: dict) -> tuple[dict | None, str | None]:
    """POST with retries on 429/5xx/network errors. Returns (json, None) or (None, error)."""
    error = None
    for attempt in range(RETRIES + 1):
        retry_after = ""
        try:
            resp = http.post(f"{BASE_URL}/chat/completions", json=body, headers=_headers(), timeout=TIMEOUT)
        except httpx.TransportError as e:
            error = f"request failed ({e.__class__.__name__})"
        else:
            # Status codes only: bodies and exception text could echo request details.
            if resp.status_code == 429 or resp.status_code >= 500:
                error = f"request failed (HTTP {resp.status_code})"
                retry_after = resp.headers.get("Retry-After", "")
            elif resp.status_code >= 400:
                return None, f"request failed (HTTP {resp.status_code})"
            else:
                try:
                    return resp.json(), None
                except ValueError:
                    return None, "response not JSON"
        if attempt < RETRIES:
            time.sleep(min(60.0, float(retry_after)) if retry_after.isdigit() else min(30, 2 ** attempt))
    return None, error


def extract_detailed(text: str, *, client: httpx.Client | None = None) -> Result:
    """One extraction with full token accounting. Never raises for API or model errors."""
    body = {
        "model": MODEL,
        "messages": [{"role": "system", "content": PROMPT}, {"role": "user", "content": text[:MAX_CHARS]}],
        "response_format": {"type": "json_object"},
        "thinking": {"type": "disabled"},
        "temperature": 0,
        "max_tokens": 2000,
    }
    started = time.monotonic()
    data, error = _post(client or _http(), body)
    if data is None:
        log.warning("deepseek: %s", error)
        return Result(None, error, seconds=time.monotonic() - started)

    usage = data.get("usage") or {}
    hit = usage.get("prompt_cache_hit_tokens", 0)
    miss = usage.get("prompt_cache_miss_tokens", usage.get("prompt_tokens", 0) - hit)
    result = Result(None, None, hit, miss, usage.get("completion_tokens", 0), time.monotonic() - started)
    choice = (data.get("choices") or [{}])[0]
    content = ((choice.get("message") or {}).get("content") or "").strip()
    if choice.get("finish_reason") != "stop":
        result.error = f"finish_reason={choice.get('finish_reason')}"
    elif not content:
        result.error = "empty content"  # JSON mode blanks out non-JSON output
    else:
        try:
            result.extraction = Extraction.model_validate_json(content)
        except ValidationError as e:
            result.error = f"schema: {e.error_count()} errors ({e.errors()[0]['loc']})"
    if result.error:
        log.warning("deepseek: %s", result.error)
    return result


def extract(text: str) -> tuple[Extraction | None, dict]:
    """(Extraction or None, {"input_tokens", "output_tokens"}) for one record's public text.

    input_tokens counts every prompt token (cache hits included), so pricing it
    with PRICES gives an upper bound on cost. Thread-safe."""
    r = extract_detailed(text)
    return r.extraction, {"input_tokens": r.prompt_cache_hit + r.prompt_cache_miss, "output_tokens": r.completion}
