"""Third-party / supply-chain involvement: campaign tagging and corroborating series.

Campaigns: a few mass third-party campaigns (MOVEit, Blackbaud, Change Healthcare...)
each produce hundreds of incidents. Tagging them lets the dashboard show whether a
rise in third-party incidents is broad-based or driven by one campaign.

Context series (table context_series): figures that aren't incidents but bear on
the trend, each with its source:
  hhs_business_associate*   HHS OCR filings with a business associate present, 2009-
                            (all rows in the cached CSVs, not just ingested ones)
  ossf_malicious_packages   OpenSSF malicious-packages reports by MAL-id year and ecosystem
  reference/supply_chain_figures.csv   published figures (ITRC, Verizon DBIR, Sonatype)
"""

import csv
import logging
import re
import sqlite3
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .config import CACHE_DIR, ROOT

log = logging.getLogger("breachcomber.supplychain")

REFERENCE_CSV = ROOT / "reference" / "supply_chain_figures.csv"
OSSF_REPO = "https://github.com/ossf/malicious-packages.git"
OSSF_DIR = CACHE_DIR / "ossf-malicious"
HHS_CSVS = (CACHE_DIR / "hhs_ocr" / "archive.csv", CACHE_DIR / "hhs_ocr" / "under_investigation.csv")


@dataclass(frozen=True)
class Campaign:
    name: str
    kind: str  # taxonomy.THIRD_PARTY slug implied by membership
    start: str  # incident window (event or reported date), inclusive
    end: str
    text: re.Pattern | None = None  # matched against an incident's record titles, bodies and name
    cves: frozenset[str] = field(default_factory=frozenset)

    def matches(self, cves: set[str], texts: list[str], day: str | None) -> bool:
        if cves & self.cves:
            return True
        if not self.text or not day or not (self.start <= day <= self.end):
            return False
        return any(_mentions(self.text, t) for t in texts if t)


# "This incident is separate from / unrelated to the MOVEit attacks": a mention that rules it out.
_DISCLAIMER = re.compile(r"\b(?:separate|unrelated|not related|distinct|no connection|not connected|not part of|"
                         r"not involve|did not)\b", re.I)


def _mentions(rx: re.Pattern, text: str) -> bool:
    for m in rx.finditer(text):
        if not _DISCLAIMER.search(text[max(0, m.start() - 120): m.end() + 120]):
            return True
    return False


def _rx(p: str) -> re.Pattern:
    return re.compile(p)


CAMPAIGNS = (
    Campaign("Blackbaud (2020)", "vendor_breach", "2020-05-01", "2021-06-30", _rx(r"\bBlackbaud\b")),
    Campaign("SolarWinds Orion (2020)", "software_supply_chain", "2020-03-01", "2021-12-31", _rx(r"\bSolarWinds\b|\bSUNBURST\b"),
             frozenset({"CVE-2020-10148"})),
    Campaign("Accellion FTA (2020-21)", "third_party_software", "2020-12-01", "2021-12-31", _rx(r"\bAccellion\b"),
             frozenset({"CVE-2021-27101", "CVE-2021-27102", "CVE-2021-27103", "CVE-2021-27104"})),
    Campaign("Kaseya VSA (2021)", "msp_it_provider", "2021-07-01", "2021-12-31", _rx(r"\bKaseya\b"), frozenset({"CVE-2021-30116"})),
    Campaign("GoAnywhere MFT (2023)", "third_party_software", "2023-01-01", "2023-12-31", _rx(r"\bGoAnywhere\b|\bNationsBenefits\b"),
             frozenset({"CVE-2023-0669"})),
    Campaign("MOVEit Transfer (2023)", "third_party_software", "2023-05-01", "2024-06-30", _rx(r"\bMOVEit\b|\bWelltok\b"),
             frozenset({"CVE-2023-34362", "CVE-2023-35036", "CVE-2023-35708"})),
    Campaign("Perry Johnson & Associates (2023)", "vendor_breach", "2023-04-01", "2024-06-30",
             _rx(r"\bPerry Johnson\b|\bPJ&A\b")),
    Campaign("Change Healthcare (2024)", "vendor_breach", "2024-02-01", "2025-06-30", _rx(r"\bChange Healthcare\b")),
    Campaign("Snowflake customer tenants (2024)", "msp_it_provider", "2024-04-01", "2024-12-31",
             _rx(r"\bSnowflake\b(?=[^.]{0,80}\b(?:account|instance|environment|tenant|customer|cloud|platform|"
                 r"data warehouse)s?\b)|\bUNC5537\b")),
    Campaign("CDK Global (2024)", "msp_it_provider", "2024-06-01", "2024-12-31", _rx(r"\bCDK Global\b")),
    Campaign("Cleo file transfer (2024)", "third_party_software", "2024-10-01", "2025-06-30",
             _rx(r"\bCleo\b(?=[^.]{0,60}\b(?:Harmony|VLTrader|LexiCom|file transfer|software|vulnerabilit\w*))"
                 r"|\b(?:VLTrader|LexiCom)\b"),
             frozenset({"CVE-2024-50623", "CVE-2024-55956"})),
    Campaign("Conduent (2025)", "vendor_breach", "2025-01-01", "2026-12-31", _rx(r"\bConduent\b")),
    Campaign("Episource (2025)", "vendor_breach", "2025-01-01", "2026-06-30", _rx(r"\bEpisource\b")),
    Campaign("Salesforce / Salesloft Drift (2025)", "msp_it_provider", "2025-05-01", "2026-03-31",
             _rx(r"\bSalesloft\b|\bSalesforce\b(?=[^.]{0,80}\b(?:ShinyHunters|vishing|instance|Data Loader|OAuth|"
                 r"Drift|connected app)\b)")),
    Campaign("Oracle E-Business Suite (2025)", "third_party_software", "2025-07-01", "2026-06-30",
             _rx(r"\bE-Business Suite\b|\bOracle EBS\b"), frozenset({"CVE-2025-61882", "CVE-2025-61884"})),
)


def tag_campaign(cves: set[str], texts: list[str], day: str | None) -> Campaign | None:
    """The known mass campaign an incident belongs to, if any (first match wins)."""
    for c in CAMPAIGNS:
        if c.matches(cves, texts, day):
            return c
    return None


# --- Context series -------------------------------------------------------------

def _store(conn: sqlite3.Connection, rows: list[tuple]) -> None:
    conn.executemany(
        """INSERT OR REPLACE INTO context_series (series, period, value, unit, breakdown, source, url, note)
           VALUES (?,?,?,?,?,?,?,?)""",
        rows,
    )


def hhs_business_associate(conn: sqlite3.Connection) -> int:
    """Yearly HHS OCR filings and the share with a business associate present (from the cached CSVs)."""
    by_year: dict[str, Counter] = defaultdict(Counter)
    for path in HHS_CSVS:
        if not path.exists():
            continue
        with path.open(encoding="utf-8-sig", errors="replace") as f:
            for row in list(csv.reader(f))[1:]:
                if len(row) < 8 or len(row[4]) < 4:
                    continue
                year = row[4][-4:]
                ba = row[7].strip().lower() == "yes"
                hacking = "hacking" in row[5].lower()
                c = by_year[year]
                c["filings"] += 1
                c["ba"] += ba
                c["hacking"] += hacking
                c["ba_hacking"] += ba and hacking
    src, url = "HHS OCR breach portal (CSV export)", "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf"
    rows = []
    for year, c in sorted(by_year.items()):
        note = "partial year" if year == max(by_year) else None
        rows += [
            ("hhs_filings", year, c["filings"], "filings", "", src, url, note),
            ("hhs_business_associate", year, c["ba"], "filings", "", src, url, note),
            ("hhs_business_associate_share", year, round(100 * c["ba"] / c["filings"], 1), "% of filings", "",
             src, url, note),
            ("hhs_business_associate_share", year,
             round(100 * c["ba_hacking"] / c["hacking"], 1) if c["hacking"] else 0, "% of filings", "hacking",
             src, url, "Hacking/IT Incident filings only"),
        ]
    conn.execute("DELETE FROM context_series WHERE series LIKE 'hhs_%'")
    _store(conn, rows)
    return len(by_year)


def _ossf_paths() -> list[str]:
    """Paths in the latest OpenSSF malicious-packages tree (blobless clone; trees only)."""
    if not (OSSF_DIR / ".git").exists():
        OSSF_DIR.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout", "--depth", "1", OSSF_REPO,
                        str(OSSF_DIR)], check=True, timeout=600)
        ref = "HEAD"
    else:
        subprocess.run(["git", "-C", str(OSSF_DIR), "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin"],
                       check=True, timeout=600)
        ref = "FETCH_HEAD"
    out = subprocess.run(["git", "-C", str(OSSF_DIR), "ls-tree", "-r", "--name-only", ref],
                         check=True, capture_output=True, text=True, timeout=300).stdout
    return out.splitlines()


_MAL = re.compile(r"^osv/malicious/([^/]+)/.*/MAL-(\d{4})-\d+\.json$")


def ossf_malicious_packages(conn: sqlite3.Connection, paths: list[str] | None = None) -> int:
    """Reports in the OpenSSF malicious-packages database by MAL-id year and ecosystem.

    The id year is when the report was filed in the database, not when the package
    was published; 2022 includes historical backfill, and bulk filings (e.g. spam
    floods in 2025) show up as spikes."""
    counts: Counter = Counter()
    for p in paths if paths is not None else _ossf_paths():
        if m := _MAL.match(p):
            eco = m.group(1).split(":")[0]
            counts[(m.group(2), eco if eco in ("npm", "pypi", "rubygems", "nuget") else "other")] += 1
    url = "https://github.com/ossf/malicious-packages"
    conn.execute("DELETE FROM context_series WHERE series = 'ossf_malicious_packages'")
    _store(conn, [("ossf_malicious_packages", year, n, "reports", eco, "OpenSSF malicious-packages (OSV)", url,
                   "by MAL-id year (year filed); current year is partial")
                  for (year, eco), n in sorted(counts.items())])
    return sum(counts.values())


def reference_figures(conn: sqlite3.Connection, path=REFERENCE_CSV) -> int:
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    series = {r["series"] for r in rows}
    conn.executemany("DELETE FROM context_series WHERE series = ?", [(s,) for s in series])
    _store(conn, [(r["series"], r["period"], float(r["value"]), r["unit"], "", r["source"], r["url"],
                   "; ".join(filter(None, [r["note"], f"read {r['read_on']}"]))) for r in rows])
    return len(rows)


def refresh_context(conn: sqlite3.Connection) -> dict[str, int]:
    """Rebuild every context series; a failing one is logged and skipped."""
    done = {}
    for name, fn in (("hhs", hhs_business_associate), ("ossf", ossf_malicious_packages),
                     ("reference", reference_figures)):
        try:
            done[name] = fn(conn)
        except Exception as e:  # noqa: BLE001 - one series must not block the others
            log.warning("context series %s failed: %r", name, e)
    conn.commit()
    return done


if __name__ == "__main__":  # python -m breachcomber.supplychain
    from . import db

    logging.basicConfig(level=logging.INFO)
    print(refresh_context(db.connect()))
