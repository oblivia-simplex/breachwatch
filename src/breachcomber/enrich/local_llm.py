"""Client for the local model on wintermute (llama-server, OpenAI-compatible).

Used for cheap, simple passes (triage, short extractions) ahead of or instead
of the Anthropic model. Output is constrained to a JSON schema by the server's
grammar sampler, and the model's thinking mode is off: these are lookups, not
reasoning tasks, and thinking multiplies latency on the single server slot.
"""

import json
import logging
import os

import httpx

log = logging.getLogger("breachcomber.local_llm")

URL = os.environ.get("BREACHCOMBER_LOCAL_LLM_URL", "http://127.0.0.1:8080/v1")
MODEL = os.environ.get("BREACHCOMBER_LOCAL_LLM_MODEL", "bonsai")
MAX_CHARS = 30_000


def unavailable() -> str | None:
    try:
        resp = httpx.get(f"{URL}/models", timeout=5)
        resp.raise_for_status()
    except httpx.HTTPError as e:
        return f"local model server not reachable at {URL} ({e.__class__.__name__})"
    ids = {m.get("id") for m in resp.json().get("data", [])}
    if MODEL not in ids:
        return f"model {MODEL!r} not served at {URL} (has {sorted(ids)})"
    return None


def extract(text: str, system: str, schema: dict, *, max_tokens: int = 1000, timeout: float = 300) -> dict | None:
    """One schema-constrained completion over `text`. Returns the parsed object, or None on failure."""
    body = {
        "model": MODEL,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": text[:MAX_CHARS]}],
        "response_format": {"type": "json_schema", "json_schema": {"name": "extraction", "schema": schema}},
        "chat_template_kwargs": {"enable_thinking": False},
        "temperature": 0,
        "max_tokens": max_tokens,
    }
    try:
        resp = httpx.post(f"{URL}/chat/completions", json=body, timeout=timeout)
        resp.raise_for_status()
        choice = resp.json()["choices"][0]
    except (httpx.HTTPError, KeyError, IndexError, ValueError) as e:
        log.warning("local llm: request failed: %r", e)
        return None
    if choice.get("finish_reason") != "stop":
        log.warning("local llm: finish_reason=%s", choice.get("finish_reason"))
        return None
    try:
        return json.loads(choice["message"]["content"])
    except (json.JSONDecodeError, TypeError) as e:
        log.warning("local llm: invalid JSON: %r", e)
        return None


TRIAGE_SYSTEM = """You screen texts for a data-breach database. Answer is_breach_report = true only if the text \
reports a specific, named organization's security incident (a breach, intrusion, ransomware or extortion attack, \
data leak or exposure, account compromise). Answer false for vulnerability advisories, product or policy news, \
research, roundups without a primary victim, and scams against individuals. victim_org is that organization's \
name as written, or "" if none."""

TRIAGE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["is_breach_report", "victim_org"],
    "properties": {"is_breach_report": {"type": "boolean"}, "victim_org": {"type": "string"}},
}


def triage(text: str) -> tuple[bool, str] | None:
    """(is_breach_report, victim_org) for a narrative text, or None if the model call failed."""
    out = extract(text, TRIAGE_SYSTEM, TRIAGE_SCHEMA, max_tokens=200)
    if out is None:
        return None
    return bool(out["is_breach_report"]), out["victim_org"].strip()
