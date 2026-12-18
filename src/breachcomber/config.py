"""Runtime configuration: paths, settings and API keys.

Settings live in `breachcomber.toml` at the project root (copy
`breachcomber.example.toml`; point BREACHCOMBER_CONFIG elsewhere if you like).
Each setting resolves, first match wins, from:

  1. its environment variable (handy in Docker or CI),
  2. breachcomber.toml,
  3. for API keys only, a file in `.api-keys/` (one key per file, the older layout),
  4. the built-in default.

`breachcomber config` prints the effective settings, with keys masked.
"""

import os
import tomllib
from pathlib import Path

ROOT = Path(os.environ.get("BREACHCOMBER_ROOT", Path(__file__).resolve().parents[2]))
CONFIG_PATH = Path(os.environ.get("BREACHCOMBER_CONFIG", ROOT / "breachcomber.toml"))
KEYS_DIR = ROOT / ".api-keys"


def _load() -> dict:
    if not CONFIG_PATH.is_file():
        return {}
    with CONFIG_PATH.open("rb") as fh:
        return tomllib.load(fh)


_CONFIG = _load()


def setting(section: str, key: str, env: str | None = None, default=None):
    """One setting: environment variable, then breachcomber.toml [section] key, then default."""
    if env and (value := os.environ.get(env)) not in (None, ""):
        return value
    value = _CONFIG.get(section, {}).get(key)
    return default if value in (None, "") else value


# --- paths -----------------------------------------------------------------------
def _path(value) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else CONFIG_PATH.parent / p


DATA_DIR = _path(setting("paths", "data_dir", "BREACHCOMBER_DATA", ROOT / "data"))
DB_PATH = Path(os.environ.get("BREACHCOMBER_DB", DATA_DIR / "breachcomber.db"))
CACHE_DIR = DATA_DIR / "cache"
# The committed database export (see `breachcomber db export`); a fresh install imports it.
SNAPSHOT_DIR = _path(setting("paths", "snapshot_dir", "BREACHCOMBER_SNAPSHOT", ROOT / "snapshot"))

# --- sources ----------------------------------------------------------------------
# Earliest breach/report date we ingest.
START_DATE = str(setting("sources", "start_date", "BREACHCOMBER_START", "2020-01-01"))
# Sources to skip in scheduled updates (names as in `breachcomber status`).
DISABLED_SOURCES = set(setting("sources", "disabled", None, []))
# SEC EDGAR rejects requests without a contact in the User-Agent ("Jane Doe jane@example.org");
# the SEC source runs only when this is set.
SEC_CONTACT = setting("sources", "sec_contact", "BREACHCOMBER_CONTACT")
# GDELT throttles hard; this many successful history requests per update keeps runs short.
GDELT_REQUESTS = int(setting("sources", "gdelt_requests_per_update", "BREACHCOMBER_GDELT_REQUESTS", 10))

USER_AGENT = "Breachcomber/0.1 (breach research dashboard)"

# --- LLM extraction ------------------------------------------------------------------
# Lifetime spend caps (USD), enforced from the llm_usage ledger in the database, so they
# carry over when the database is copied or restored from the snapshot.
LLM_BUDGET_USD = float(setting("llm", "anthropic_budget_usd", "BREACHCOMBER_LLM_BUDGET_USD", 50))
DEEPSEEK_BUDGET_USD = float(setting("llm", "deepseek_budget_usd", "BREACHCOMBER_DEEPSEEK_BUDGET_USD", 50))
DEEPSEEK_MODEL = str(setting("llm", "deepseek_model", "BREACHCOMBER_DEEPSEEK_MODEL", "deepseek-flash"))
ANTHROPIC_MODEL = str(setting("llm", "anthropic_model", "BREACHCOMBER_LLM_MODEL", "claude-opus-5-5"))
# Records read by the LLM per scheduled update (new news, notices, letters).
LLM_RECORDS_PER_UPDATE = int(setting("llm", "records_per_update", "BREACHCOMBER_LLM_RECORDS", 400))

# --- schedule ------------------------------------------------------------------------
UPDATE_INTERVAL_HOURS = float(setting("schedule", "update_interval_hours", "BREACHCOMBER_UPDATE_HOURS", 6))

# --- server ----------------------------------------------------------------------------
DOMAIN = setting("server", "domain", "BREACHCOMBER_DOMAIN", "localhost")
# Public deployment: the API explorer (/docs, /redoc, /openapi.json) is switched off.
PUBLIC = str(setting("server", "public", "BREACHCOMBER_PUBLIC", False)).lower() in ("1", "true", "yes")

# --- API keys ----------------------------------------------------------------------------
# Environment variable -> (breachcomber.toml [keys] entry, legacy .api-keys file).
KEYS = {
    "DEEPSEEK_API_KEY": ("deepseek", "deepseek-api-key"),
    "ANTHROPIC_API_KEY": ("anthropic", "anthropic-api-key"),
    "VULNCHECK_TOKEN": ("vulncheck", "vulncheck-token"),
    "COURTLISTENER_API_KEY": ("courtlistener", "courtlistener-api-key"),
}


def _read_key_file(path: str) -> str | None:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = CONFIG_PATH.parent / p  # relative to the config file, wherever it lives
    return (p.read_text().strip() or None) if p.is_file() else None


def api_key(name: str) -> str | None:
    """A key from the environment, then breachcomber.toml ([keys] <name>_file = path to a file
    holding it, or <name> = the key inline), then the legacy .api-keys/ file."""
    if value := os.environ.get(name):
        return value
    toml_key, file_name = KEYS.get(name, (name.lower(), name.lower().replace("_", "-")))
    keys = _CONFIG.get("keys", {})
    if path := keys.get(f"{toml_key}_file"):
        if value := _read_key_file(str(path)):
            return value
    if value := keys.get(toml_key):
        return str(value).strip() or None
    path = KEYS_DIR / file_name
    if path.is_file():
        return path.read_text().strip() or None
    return None


def inline_keys() -> list[str]:
    """[keys] entries holding a key inline, which must not be committed."""
    return [k for k, v in _CONFIG.get("keys", {}).items() if not k.endswith("_file") and v]


def describe() -> list[tuple[str, str]]:
    """Effective settings for `breachcomber config`, keys masked."""
    def mask(v):
        return f"set (…{v[-4:]})" if v and len(v) > 8 else ("set" if v else "not set")

    rows = [
        ("config file", f"{CONFIG_PATH} ({'found' if CONFIG_PATH.is_file() else 'missing: using defaults'})"),
        ("database", str(DB_PATH)),
        ("snapshot", str(SNAPSHOT_DIR)),
        ("domain", str(DOMAIN)),
        ("start date", START_DATE),
        ("update interval", f"{UPDATE_INTERVAL_HOURS:g} h"),
        ("disabled sources", ", ".join(sorted(DISABLED_SOURCES)) or "none"),
        ("SEC contact", "set" if SEC_CONTACT else "not set (SEC EDGAR source off)"),
        ("GDELT requests per update", str(GDELT_REQUESTS)),
        ("DeepSeek model / cap", f"{DEEPSEEK_MODEL} / ${DEEPSEEK_BUDGET_USD:g}"),
        ("Anthropic model / cap", f"{ANTHROPIC_MODEL} / ${LLM_BUDGET_USD:g}"),
        ("LLM records per update", str(LLM_RECORDS_PER_UPDATE)),
    ]
    rows += [(f"key: {toml_key}", mask(api_key(env))) for env, (toml_key, _) in KEYS.items()]
    if inline := inline_keys():
        rows.append(("WARNING", f"keys written inline in {CONFIG_PATH.name}: {', '.join(inline)}; "
                                "use <name>_file = \"path\" before committing it"))
    return rows
