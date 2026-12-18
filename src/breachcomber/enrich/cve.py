"""CVE intelligence from VulnCheck (KEV + NVD mirror) for 0-day vs n-day timing.

An incident's exploited CVE is classed:
  zero_day  the incident started before the CVE was published, or the CVE was
            exploited in the wild by publication (+3 days slack) and the incident
            falls within two weeks of publication (or its date is unknown)
  n_day     otherwise, once publication and exploitation dates are known
"""

import sqlite3
from datetime import date, timedelta

from .. import http
from ..config import api_key
from ..db import now

API = "https://api.vulncheck.com/v3/index"
REFRESH_DAYS = 30


def _fetch(index: str, cve: str, token: str) -> dict | None:
    resp = http.get(f"{API}/{index}", params={"cve": cve}, min_interval=0.5,
                    headers={"Authorization": f"Bearer {token}"})
    data = resp.json().get("data") or []
    return data[0] if data else None


def refresh(conn: sqlite3.Connection, cves: set[str]) -> int:
    """Fetch intel for CVEs that are missing or stale. Returns number fetched."""
    token = api_key("VULNCHECK_TOKEN")
    if not token:
        return 0
    cutoff = (date.today() - timedelta(days=REFRESH_DAYS)).isoformat()
    fresh = {r[0] for r in conn.execute("SELECT cve FROM cve_intel WHERE fetched_at >= ?", (cutoff,))}
    n = 0
    for cve in sorted(cves - fresh):
        nvd = _fetch("nist-nvd2", cve, token)
        kev = _fetch("vulncheck-kev", cve, token)
        evidence = sorted(e["date_added"][:10] for e in (kev or {}).get("vulncheck_reported_exploitation") or []
                          if e.get("date_added"))
        conn.execute(
            """INSERT OR REPLACE INTO cve_intel (cve, published, first_exploited, kev_date_added, ransomware_use,
                   vendor, product, fetched_at) VALUES (?,?,?,?,?,?,?,?)""",
            (cve, (nvd or {}).get("published", "")[:10] or None, evidence[0] if evidence else None,
             (kev or {}).get("date_added", "")[:10] or None, (kev or {}).get("knownRansomwareCampaignUse"),
             (kev or {}).get("vendorProject"), (kev or {}).get("product"), now()),
        )
        n += 1
        if n % 25 == 0:
            conn.commit()
    conn.commit()
    return n


def latest_possible(d: str, precision: str) -> str:
    """Last day a partially known date could be: ("2023-06-01", "month") -> "2023-06-30"."""
    if precision == "year":
        return d[:4] + "-12-31"
    if precision == "month":
        y, m = int(d[:4]), int(d[5:7])
        return (date(y + (m == 12), m % 12 + 1, 1) - timedelta(days=1)).isoformat()
    return d


def exploit_timing(intel: list[sqlite3.Row], incident_date: str | None) -> str | None:
    """Classify an incident's exploitation as zero_day / n_day from its CVEs' intel rows.

    `incident_date` should be the latest the incident could have started (see
    latest_possible), so an imprecise date never manufactures a zero-day."""
    verdicts = []
    for row in intel:
        published = row["published"]
        if not published:
            continue
        pub = date.fromisoformat(published)
        if incident_date and date.fromisoformat(incident_date) < pub:
            verdicts.append("zero_day")
        elif (row["first_exploited"] and date.fromisoformat(row["first_exploited"]) <= pub + timedelta(days=3)
              and (not incident_date or date.fromisoformat(incident_date) <= pub + timedelta(days=14))):
            # Part of a zero-day campaign, and hit around disclosure rather than long after the patch.
            verdicts.append("zero_day")
        else:
            verdicts.append("n_day")
    if not verdicts:
        return None
    return "zero_day" if "zero_day" in verdicts else "n_day"
