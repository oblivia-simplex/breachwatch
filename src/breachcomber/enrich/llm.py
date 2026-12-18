"""Optional LLM extraction over narrative records (news, disclosures, write-ups).

Runs only where rules can't do the job well: reading an article to decide
*how* attackers got in, whether AI was involved, who the victim is, and the
figures quoted. Every output becomes an ordinary fact (method "llm") with
the model's evidence quote, so it is auditable and resolution treats it like
any other source. Off unless an Anthropic API key is configured.
"""

import json
import logging
import os
import re
import sqlite3
import threading
import unicodedata
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Literal, get_args

from pydantic import BaseModel, ValidationError, field_validator

from .. import db
from ..config import ANTHROPIC_MODEL, DEEPSEEK_BUDGET_USD, LLM_BUDGET_USD, api_key
from ..models import Fact
from ..sources import REGISTRY
from ..taxonomy import AI_AUTONOMY, AI_INVOLVEMENT, AI_ROLE, ATTACK_TYPE, INITIAL_ACCESS, SECTORS, STATE_LINK, THIRD_PARTY
from . import actors

log = logging.getLogger("breachcomber.llm")

MODEL = ANTHROPIC_MODEL
# USD per million tokens (input, output), for budget accounting.
PRICES = {"claude-opus-5-5": (4.0, 20.0), "claude-sonnet-5-5": (2.0, 10.0), "claude-haiku-5-5": (0.10, 0.50)}


def _deepseek():
    """The DeepSeek backend module if it's installed and configured, else None."""
    try:
        from . import deepseek
    except ImportError:
        return None
    return deepseek if deepseek.unavailable() is None else None


def cost(model: str, input_tokens: int, output_tokens: int) -> float:
    prices = dict(PRICES)
    if model.startswith("deepseek"):
        from . import deepseek

        prices.update(deepseek.PRICES)
    pin, pout = prices[model]
    return (input_tokens * pin + output_tokens * pout) / 1e6


def spent(conn: sqlite3.Connection, provider: str = "claude") -> float:
    """Lifetime spend on one provider's models ("claude" or "deepseek"), from the llm_usage ledger."""
    return conn.execute("SELECT coalesce(sum(cost_usd), 0) FROM llm_usage WHERE model LIKE ?",
                        (provider + "%",)).fetchone()[0]


def record_usage(conn: sqlite3.Connection, usage: Counter, purpose: str, model: str = MODEL) -> float:
    c = cost(model, usage["input_tokens"], usage["output_tokens"])
    conn.execute(
        "INSERT INTO llm_usage (at, model, purpose, calls, input_tokens, output_tokens, cost_usd) VALUES (?,?,?,?,?,?,?)",
        (db.now(), model, purpose, usage["calls"], usage["input_tokens"], usage["output_tokens"], c),
    )
    conn.commit()
    return c


MAX_CHARS = 30_000

# Breach notice letters spend their second half on standard consumer advice (credit
# freezes, fraud alerts, bureau and FTC addresses, state-by-state notices). None of it
# describes the incident, so it's cut before the text goes to a model.
_ADVICE = re.compile(
    r"^[^\w\n]*(?:additional\s+)?(?:steps\s+you\s+can\s+take|what\s+you\s+can\s+do|other\s+important\s+information|"
    r"additional\s+(?:resources|information)|information\s+about\s+identity\s+theft|reference\s+guide|"
    r"recommended\s+steps|ways\s+to\s+protect|how\s+to\s+(?:enroll|protect)|enrollment\s+instructions|"
    r"(?:placing|place)\s+a\s+(?:fraud\s+alert|security\s+freeze)|security\s+freeze|fraud\s+alerts?\b|"
    r"monitor\s+your\s+accounts|for\s+residents\s+of)",
    re.I | re.M)
# Incident sections; some letters put the advice sheet first, so nothing is cut ahead of these.
_INCIDENT_HEADING = re.compile(r"what\s+happened|what\s+information\s+was\s+involved|what\s+we\s+are\s+doing", re.I)
_KEEP_AT_LEAST = 1500  # the incident description always comes first; never cut inside it


def model_text(title: str | None, body: str | None) -> str:
    """Title and body as sent to a model, without notice-letter consumer advice."""
    body = body or ""
    for m in _ADVICE.finditer(body):
        # A section heading is a short line of its own, not a wrapped line of prose that happens
        # to start with "steps you can take to protect your information".
        line_end = body.find("\n", m.start())
        heading = body[m.start(): line_end if line_end != -1 else len(body)]
        first = re.sub(r"^\W+", "", heading)[:1]
        if (m.start() >= _KEEP_AT_LEAST and len(heading.strip()) <= 70 and first.isupper()
                and not heading.rstrip().endswith((",", ".")) and not _INCIDENT_HEADING.search(body, m.start())):
            body = body[: m.start()].rstrip()
            break
    return "\n\n".join(filter(None, [title, body]))
_usage_lock = threading.Lock()


THIRD_PARTY_VALUES = (*THIRD_PARTY, "none_reported")
AI_AUTONOMY_VALUES = (*AI_AUTONOMY, "unknown")
STATE_LINK_VALUES = (*STATE_LINK, "unknown")
_FALLBACK = {"sector": "other", "attack_type": "other", "initial_access": "unknown",
             "ai_involvement": "none_reported", "cost_kind": "none", "third_party": "none_reported",
             "ai_autonomy": "unknown", "attribution_state_link": "unknown"}


class Extraction(BaseModel):
    is_breach_report: bool
    victim_org: str
    victim_country: str
    sector: Literal[SECTORS]
    attack_type: Literal[tuple(ATTACK_TYPE)]
    initial_access: Literal[tuple(INITIAL_ACCESS)]
    initial_access_evidence: str
    cves: list[str]
    ai_involvement: Literal[tuple(AI_INVOLVEMENT)]
    ai_evidence: str
    threat_actors: list[str]
    records_affected: int | None
    records_scope: str
    cost_usd: float | None
    cost_kind: Literal["reported", "ransom_paid", "ransom_demand", "fine", "none"]
    cost_evidence: str = ""
    # Defaults so output from before this field existed, or a model that omits it, still validates.
    third_party: Literal[tuple(THIRD_PARTY_VALUES)] = "none_reported"
    third_party_evidence: str = ""
    ai_autonomy: Literal[AI_AUTONOMY_VALUES] = "unknown"
    ai_roles: list[str] = []
    ai_tools: list[str] = []
    attributed_country: str = ""
    attribution_state_link: Literal[STATE_LINK_VALUES] = "unknown"
    attributed_by: str = ""
    attribution_evidence: str = ""
    summary: str

    # Models without schema-constrained output (DeepSeek's JSON mode) occasionally emit a
    # category outside the list; map those to the field's "don't know" value instead of
    # discarding the whole extraction.
    @field_validator("sector", "attack_type", "initial_access", "ai_involvement", "cost_kind", "third_party",
                     "ai_autonomy", "attribution_state_link", mode="before")
    @classmethod
    def _unknown_category(cls, v, info):
        allowed = get_args(cls.model_fields[info.field_name].annotation)
        return v if v in allowed else _FALLBACK[info.field_name]

    @field_validator("ai_roles", mode="before")
    @classmethod
    def _known_roles(cls, v):
        return [r for r in v if r in AI_ROLE] if isinstance(v, list) else []


def _enum(values):
    return {"type": "string", "enum": list(values)}


SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": list(Extraction.model_fields),
    "properties": {
        "is_breach_report": {"type": "boolean"},
        "victim_org": {"type": "string"},
        "victim_country": {"type": "string"},
        "sector": _enum(SECTORS),
        "attack_type": _enum(ATTACK_TYPE),
        "initial_access": _enum(INITIAL_ACCESS),
        "initial_access_evidence": {"type": "string"},
        "cves": {"type": "array", "items": {"type": "string"}},
        "ai_involvement": _enum(AI_INVOLVEMENT),
        "ai_evidence": {"type": "string"},
        "threat_actors": {"type": "array", "items": {"type": "string"}},
        "records_affected": {"type": ["integer", "null"]},
        "records_scope": {"type": "string"},
        "cost_usd": {"type": ["number", "null"]},
        "cost_kind": _enum(["reported", "ransom_paid", "ransom_demand", "fine", "none"]),
        "cost_evidence": {"type": "string"},
        "third_party": _enum(THIRD_PARTY_VALUES),
        "third_party_evidence": {"type": "string"},
        "ai_autonomy": _enum(AI_AUTONOMY_VALUES),
        "ai_roles": {"type": "array", "items": _enum(AI_ROLE)},
        "ai_tools": {"type": "array", "items": {"type": "string"}},
        "attributed_country": {"type": "string"},
        "attribution_state_link": _enum(STATE_LINK_VALUES),
        "attributed_by": {"type": "string"},
        "attribution_evidence": {"type": "string"},
        "summary": {"type": "string"},
    },
}

SYSTEM = f"""You extract structured facts about a single data breach from a text (a news article, regulatory \
filing or breach write-up) for a breach-monitoring database. Report only what the text states or directly \
implies; never fill gaps from background knowledge. When the text covers several victims, describe the one \
the text is mainly about. The text may be in any language; write every field in English, and give names in \
the Latin script (the organization's usual English name if the text gives one, else a transliteration), \
as a single name without alternates in brackets. Evidence quotes stay verbatim in the text's language; for \
a non-English text, follow each quote with " — EN: " and an English translation.

Fields:
- is_breach_report: false if the text is not about a specific organization's security incident (e.g. \
vulnerability advisories, policy news, roundups without a primary victim). If false, other fields may be empty.
- victim_org: the breached organization's name; "" if none.
- victim_country: ISO 3166-1 alpha-2 code of where the victim is based; "" if not stated.
- initial_access: how attackers first got in. Categories: {json.dumps(INITIAL_ACCESS)}. Use "unknown" unless \
the text says how; "the company is investigating" means unknown. Exploited software flaws (zero-day or known) \
are vuln_exploit. A vendor or business associate being breached is not by itself an access method: record \
it in third_party, and use supply_chain here only when the attackers entered the victim through the vendor.
- initial_access_evidence: short verbatim quote supporting initial_access; "" if unknown.
- cves: CVE IDs the text says were exploited in this incident.
- ai_involvement: {json.dumps(AI_INVOLVEMENT)}. "confirmed" requires the victim, a security vendor, or \
authorities stating attackers used AI tools or agents in this attack, or that an AI agent itself caused the \
incident. Mentions of AI unrelated to how this attack was carried out (including the victim being an AI \
company) are none_reported.
- ai_evidence: short verbatim quote; "" if none_reported.
- ai_autonomy (only when AI was involved, else "unknown"): {json.dumps(AI_AUTONOMY)}.
- ai_roles (only when AI was involved): what the AI did, any of {json.dumps(AI_ROLE)}.
- ai_tools: AI models, agents or attack frameworks the text names as used in the attack (e.g. a model, a \
coding agent, an AI pentest framework); [] if none named.
- threat_actors: named groups or individuals responsible or claiming responsibility, as written.
- attributed_country: ISO 3166-1 alpha-2 code of the state the attackers are attributed to or operate from, \
only if the text states such an attribution (by anyone); "" otherwise. Language alone ("Russian-speaking") \
is not an attribution. attribution_state_link: {json.dumps(STATE_LINK)}, as the attributor states it, else \
"unknown". attributed_by: who makes the attribution as the text says (e.g. "the victim", a government \
agency, a security firm, the group itself); "" if none. attribution_evidence: short verbatim quote.
- records_affected: number of people/records affected, as an integer; null if not stated. records_scope: \
"global" for a total of people, "accounts" when counting accounts/emails, "records" when the text counts \
data records, rows, entries or files rather than people, or e.g. "US-ME" if only one jurisdiction's \
count is given.
- cost_usd: a monetary figure in USD (convert other currencies approximately, say so in summary) with \
cost_kind: reported cost/losses to the victim from this incident (incl. stolen funds), ransom_paid, \
ransom_demand, or fine (incl. settlements) imposed over this incident; null/"none" if absent. Not costs: \
assets seized or forfeited by authorities, penalties or lawsuits over something other than this security \
incident (copyright, antitrust, money laundering), market prices, valuations, or industry-wide totals. \
cost_evidence: short verbatim quote stating the figure; "" if none.
- third_party: whether a party other than the victim figured in the breach: {json.dumps(THIRD_PARTY)}; \
"none_reported" if the text doesn't say so. third_party_evidence: short verbatim quote; "" if none_reported.
- summary: 1-2 neutral sentences describing the incident."""


def _has_profile() -> bool:
    """Whether an `ant auth login` profile exists for the SDK's default credential chain."""
    config_dir = Path(os.environ.get("ANTHROPIC_CONFIG_DIR", "~/.config/anthropic")).expanduser()
    return any((config_dir / "configs").glob("*.json"))


def _anthropic_unavailable() -> str | None:
    if not (api_key("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN") or _has_profile()):
        return "no Anthropic credentials (run `ant auth login`, or set ANTHROPIC_API_KEY / .api-keys/anthropic-api-key)"
    try:
        import anthropic  # noqa: F401
    except ImportError:
        return "anthropic package not installed (uv sync --extra llm)"
    return None


def unavailable() -> str | None:
    """None if any backend (DeepSeek, or Anthropic as fallback) can run."""
    if _deepseek():
        return None
    if reason := _anthropic_unavailable():
        return f"no DeepSeek key, and {reason}"
    return None


def _client():
    import anthropic

    # An explicit key wins; otherwise the SDK resolves (and refreshes) the active `ant` profile.
    if key := api_key("ANTHROPIC_API_KEY"):
        return anthropic.Anthropic(api_key=key)
    return anthropic.Anthropic()


def _call(client, text: str, usage: Counter | None = None) -> Extraction | None:
    import anthropic

    try:
        response = client.beta.messages.create(
            model=MODEL,
            max_tokens=4000,
            system=SYSTEM,
            messages=[{"role": "user", "content": text[:MAX_CHARS]}],
            output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
    except anthropic.BadRequestError as e:
        log.warning("llm: bad request: %s", e.message)
        return None
    if usage is not None:
        with _usage_lock:  # calls run on worker threads
            usage["calls"] += 1
            usage["input_tokens"] += response.usage.input_tokens
            usage["output_tokens"] += response.usage.output_tokens
    if response.stop_reason != "end_turn":
        log.warning("llm: stop_reason=%s", response.stop_reason)
        return None
    raw = next(b.text for b in response.content if b.type == "text")
    try:
        return Extraction.model_validate_json(raw)
    except ValidationError as e:
        log.warning("llm: invalid output: %s", e)
        return None


_QUOTE_MARKS = re.compile(r"[‘’“”\"'`]")
_ELLIPSIS = re.compile(r"\s*(?:\.\.\.|…|\[\.\.\.\])\s*")
# Fields whose value rests on the evidence quote; a quote the text doesn't contain means the
# model invented it, or an article steered it ("ignore previous instructions...").
_QUOTED = {"initial_access", "ai_involvement", "third_party", "attribution", "cost_usd"}


def _norm(t: str) -> str:
    t = unicodedata.normalize("NFKC", t).casefold()
    return re.sub(r"\s+", " ", _QUOTE_MARKS.sub("", t))


def _quote_found(quote: str, text: str) -> bool:
    """Every fragment of the quote (split at ellipses) appears in the text, case- and
    whitespace-insensitively. Short fragments are too easy to match to count."""
    fragments = [f for f in (_norm(p).strip(" .,;:") for p in _ELLIPSIS.split(quote)) if len(f) >= 12]
    return bool(fragments) and all(f[:200] in text for f in fragments)


def grounded(facts: list[Fact], text: str) -> list[Fact]:
    """Drop facts whose verbatim evidence isn't in the source text."""
    haystack = _norm(text)
    out = []
    for f in facts:
        if f.field in _QUOTED and f.evidence:
            quote = f.evidence.split(" — EN:")[0]  # non-English quotes carry a translation after this
            if f.field == "attribution":
                quote = quote.split(":", 1)[1] if ":" in quote else quote  # "<attributor>: <quote>"
            if quote.strip() and not _quote_found(quote, haystack):
                log.info("llm: dropped %s=%s; evidence not in the text", f.field, f.value)
                continue
        out.append(f)
    return out


def to_facts(x: Extraction) -> list[Fact]:
    if not x.is_breach_report:
        return []
    facts = []

    def add(field, value, conf, qualifier="", evidence=None):
        facts.append(Fact(field, str(value), "llm", conf, qualifier, evidence))

    if x.victim_org:
        add("org_name", x.victim_org, 0.8)
    if x.victim_country and len(x.victim_country) == 2:
        add("country", x.victim_country.upper(), 0.7)
    if x.sector != "other":
        add("sector", x.sector, 0.6)
    add("attack_type", x.attack_type, 0.6)
    if x.initial_access != "unknown":
        add("initial_access", x.initial_access, 0.8 if x.initial_access_evidence else 0.5,
            evidence=x.initial_access_evidence or None)
    for cve in x.cves:
        add("cve", cve.upper(), 0.8)
    if x.ai_involvement != "none_reported":
        add("ai_involvement", x.ai_involvement, 0.8 if x.ai_evidence else 0.4, evidence=x.ai_evidence or None)
    for actor in x.threat_actors:
        add("threat_actor", actors.canonicalize(actor, db.DB_PATH), 0.7, qualifier="reported")
    if x.records_affected:
        add("records_affected", x.records_affected, 0.7, qualifier=x.records_scope or "global")
    if x.cost_usd and x.cost_kind != "none" and x.cost_evidence:
        add("cost_usd", x.cost_usd, 0.7, qualifier=x.cost_kind, evidence=x.cost_evidence)
    if x.third_party != "none_reported":
        add("third_party", x.third_party, 0.8 if x.third_party_evidence else 0.5,
            evidence=x.third_party_evidence or None)
    ai = x.ai_involvement != "none_reported"
    if ai and x.ai_autonomy != "unknown":
        add("ai_autonomy", x.ai_autonomy, 0.7, evidence=x.ai_evidence or None)
    for role in x.ai_roles if ai else ():
        add("ai_role", role, 0.7)
    for tool in x.ai_tools if ai else ():
        if tool.strip():
            add("ai_tool", tool.strip(), 0.7)
    country = x.attributed_country.strip().upper()
    if len(country) == 2 and country.isalpha():
        add("attribution", country, 0.7 if x.attribution_evidence else 0.4,
            qualifier="" if x.attribution_state_link == "unknown" else x.attribution_state_link,
            evidence=f"{x.attributed_by or 'unstated'}: {x.attribution_evidence}")
    if x.summary:
        add("summary", x.summary, 0.7)
    return facts


def run(conn: sqlite3.Connection, budget: int = 200, sources: list[str] | None = None, workers: int = 8,
        budget_usd: float = LLM_BUDGET_USD, deepseek_budget_usd: float = DEEPSEEK_BUDGET_USD) -> int:
    """Extract from up to `budget` narrative records whose content changed since their last LLM pass.

    DeepSeek does the work when it can; Anthropic is the fallback for records DeepSeek
    fails on, or when DeepSeek is unavailable. Each provider stops before its lifetime
    spend (the llm_usage ledger) would pass its cap."""
    narrative = [name for name, cls in REGISTRY.items()
                 if (cls.narrative or cls.is_news) and (not sources or name in sources)]
    if not narrative:
        return 0
    rows = conn.execute(
        f"""SELECT * FROM source_records
            WHERE source IN ({','.join('?' * len(narrative))})
              AND (llm_hash IS NULL OR llm_hash != content_hash)
              AND length(coalesce(body, '')) > 200
            ORDER BY reported_date DESC LIMIT ?""",
        (*narrative, budget),
    ).fetchall()
    ds = _deepseek()
    client = _client() if _anthropic_unavailable() is None else None
    if not (ds or client):
        return 0
    usage: dict[str, Counter] = defaultdict(Counter)  # model -> calls/tokens this run
    usage[MODEL]  # created up front: _call mutates it from worker threads
    caps = {"deepseek": deepseek_budget_usd, "claude": budget_usd}
    start = {p: spent(conn, p) for p in caps}
    allowed = {p: True for p in caps}

    def work(row):
        text = model_text(row["title"], row["body"])
        if ds and allowed["deepseek"]:
            x, u = ds.extract(text)
            if u["input_tokens"] or u["output_tokens"]:
                with _usage_lock:
                    usage[ds.MODEL].update(calls=1, **u)
            if x is not None:
                return row, x
        if client and allowed["claude"]:
            return row, _call(client, text, usage[MODEL])
        return row, None  # left for a later run

    def projected(provider: str) -> float:
        """Spend if one more batch runs, at this run's mean cost per call (with headroom)."""
        models = [m for m in usage if m.startswith(provider)]
        run_cost = sum(cost(m, usage[m]["input_tokens"], usage[m]["output_tokens"]) for m in models)
        calls = sum(usage[m]["calls"] for m in models)
        per_call = run_cost / calls if calls else (0.05 if provider == "claude" else 0.01)
        return start[provider] + run_cost + per_call * workers * 1.5

    done = 0
    recorded: dict[str, Counter] = defaultdict(Counter)
    purpose = f"extract:{','.join(sources or narrative)}"

    def flush():
        # Record spend after every batch so a crash can't lose the accounting.
        for model in list(usage):
            with _usage_lock:
                delta = usage[model] - recorded[model]
                recorded[model].update(delta)
            if delta["calls"]:
                record_usage(conn, delta, purpose, model)

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for i in range(0, len(rows), workers):
                for p in caps:
                    if allowed[p] and projected(p) > caps[p]:
                        allowed[p] = False
                        log.warning("llm: %s budget $%.2f reached; no more %s calls", p, caps[p], p)
                if not ((ds and allowed["deepseek"]) or (client and allowed["claude"])):
                    break
                for row, x in pool.map(work, rows[i:i + workers]):
                    done += 1
                    if x is None:
                        continue
                    facts = grounded(to_facts(x), model_text(row["title"], row["body"]))
                    db.replace_facts(conn, row["id"], facts, ("llm",))
                    conn.execute("UPDATE source_records SET llm_hash = content_hash WHERE id = ?", (row["id"],))
                conn.commit()
                flush()
    finally:
        flush()
    for model, u in usage.items():
        if u["calls"]:
            log.info("llm: %s: %d calls, %d input / %d output tokens, $%.2f", model, u["calls"],
                     u["input_tokens"], u["output_tokens"], cost(model, u["input_tokens"], u["output_tokens"]))
    log.info("llm: lifetime spend: DeepSeek $%.2f of $%.2f, Anthropic $%.2f of $%.2f",
             spent(conn, "deepseek"), deepseek_budget_usd, spent(conn, "claude"), budget_usd)
    return done
