"""How many ransomware leak-site victims show up in official breach disclosures, and what
correlates with it. Writes one JSON dataset per question ({rows, meta}) for the
"Disclosure gap" page.

    uv run python scripts/disclosure_gap.py <out_dir>

Windows: per-victim US matching uses leak-site claims from 2024-01-01 to 2025-06-30.
ransomware.live tags fewer than half its claims with a country before 2024, and notices
take months (median ~2.5, p90 ~9.5), so later claims haven't had time to be disclosed.
"""

import json
import sqlite3
import statistics
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path

from breachcomber import config

US_FROM, US_TO = "2024-01-01", "2025-06-30"
COUNTRY_FROM, COUNTRY_TO = "2024-01-01", "2025-12-31"
# Official notices that name the breached organization.
NOTICES = ("ca_ag", "wa_ag", "in_ag", "mt_doj", "vt_ag", "de_ag", "ia_ag", "hhs_ocr", "sec_tracker", "tw_mops", "br_cvm",
           "ma_ocabr", "md_ag", "nh_doj", "sc_dca", "tx_ag", "me_ag", "or_doj", "ri_ag")
MIN_GROUP = 40  # claims needed before a group's rate is shown
NATIONAL_CSV = config.ROOT / "reference" / "national_breach_reports.csv"
# One official ransomware count per country, chosen to be as close as possible to "one report
# per victim": police and cyber-agency counts, or a regulator's deduplicated attacks.
# (regulator name prefix, metric, kind, caveat)
COMPARATORS = {
    "JP": ("National Police Agency", "ransomware_reports", "police or cyber agency", ""),
    "KR": ("MSIT / KISA", "ransomware_reports", "police or cyber agency", ""),
    "SG": ("Cyber Security Agency", "ransomware_cases", "police or cyber agency", ""),
    "NL": ("Autoriteit Persoonsgegevens", "ransomware_cases", "data-protection regulator", "distinct attacks, deduplicated"),
    "AU": ("OAIC", "ransomware_reports", "data-protection regulator", "primary notifications; small businesses exempt"),
    "FR": ("ANSSI", "ransomware_cases", "police or cyber agency", ""),
    "ES": ("INCIBE", "ransomware_cases", "police or cyber agency", ""),
    "IT": ("ACN", "ransomware_cases", "police or cyber agency", "partly compiled from leak sites"),
    "DE": ("Bundeskriminalamt", "ransomware_cases", "police or cyber agency", "partly compiled from leak sites"),
    "GB": ("Information Commissioner", "ransomware_reports", "data-protection regulator", "notifications; one incident can yield many"),
    "BR": ("ANPD", "ransomware_reports", "data-protection regulator", "incident processes; personal data only"),
    "US": ("FBI Internet Crime", "ransomware_reports", "police or cyber agency", "complaints; individuals too"),
}


def national(rows):
    """Per country: official ransomware count per year against leak-site claims per year,
    over the calendar years (2024, 2025) the official source covers in full."""
    import csv
    if not NATIONAL_CSV.exists():
        return []
    recs = list(csv.DictReader(NATIONAL_CSV.open(encoding="utf-8")))
    out = []
    for cc, (prefix, metric, kind, caveat) in COMPARATORS.items():
        mine = [r for r in recs if r["country"] == cc and r["regulator"].startswith(prefix)
                and r["metric"] == metric and not r["sector"]]
        years = {}
        for y in ("2024", "2025"):
            annual = [float(r["value"]) for r in mine if r["period"] == y]
            halves = {r["period"]: float(r["value"]) for r in mine if r["period"] in (f"{y}-H1", f"{y}-H2")}
            quarters = {r["period"]: float(r["value"]) for r in mine if r["period"] in [f"{y}-Q{q}" for q in range(1, 5)]}
            if annual:
                years[y] = annual[0]
            elif len(halves) == 2:
                years[y] = sum(halves.values())
            elif len(quarters) == 4:
                years[y] = sum(quarters.values())
        if not years:
            continue
        claims = {y: sum(1 for r in rows if r["country"] == cc and r["claimed"][:4] == y) for y in years}
        off, lk = sum(years.values()) / len(years), sum(claims.values()) / len(claims)
        source = next(r for r in mine)
        out.append({"country": cc, "years": "–".join(sorted(years)), "official_per_year": round(off, 1),
                    "leak_claims_per_year": round(lk, 1), "official_per_claim": round(off / lk, 2) if lk else None,
                    "source": source["regulator"], "kind": kind, "caveat": caveat, "source_url": source["source_url"]})
    return sorted(out, key=lambda d: -d["leak_claims_per_year"])


# Listed companies' own filings: (source, country, label).
EXCHANGE_FILINGS = (("br_cvm", "BR", "Brazil CVM material facts and market notices"),
                    ("tw_mops", "TW", "Taiwan MOPS material announcements"))


def listed(conn, rows):
    """Per exchange: cyber-incident filings by listed companies, how many of those incidents
    also appear on a leak site, and how many of the country's leak-site claims link to a filing."""
    out = []
    for source, cc, label in EXCHANGE_FILINGS:
        filings = conn.execute(
            """SELECT count(*), sum(sources LIKE '%ransomware_live%'), min(coalesce(reported_date, event_date)) FROM incidents
               WHERE EXISTS (SELECT 1 FROM json_each(sources) s WHERE s.value = ?)""", (source,)).fetchone()
        if not filings[0]:
            continue
        since = filings[2][:10]
        claims = [r for r in rows if r["country"] == cc and r["claimed"] >= since]
        out.append({"exchange": label, "country": cc, "since": since, "filings": filings[0],
                    "filings_on_leak_site": filings[1] or 0, "leak_claims": len(claims),
                    "leak_claims_with_filing": sum(1 for r in claims if r["filed_by"] and source in r["filed_by"])})
    return out


def load(conn):
    """One row per leak-site incident: the claim, its victim's country and sector, the
    posting group, and whether an official notice is in the same incident."""
    out = []
    for i in conn.execute("""
            SELECT i.id, i.sources, i.threat_actors,
                   (SELECT s.payload FROM source_records s WHERE s.incident_id = i.id AND s.source = 'ransomware_live'
                    ORDER BY s.id LIMIT 1) AS payload,
                   (SELECT min(coalesce(s.reported_date, s.event_date)) FROM source_records s
                    WHERE s.incident_id = i.id AND s.source = 'ransomware_live') AS claimed
            FROM incidents i WHERE i.sources LIKE '%ransomware_live%'"""):
        if not i["claimed"]:
            continue
        p = json.loads(i["payload"])
        srcs = json.loads(i["sources"])
        notices = [s for s in srcs if s in NOTICES]
        filed = conn.execute(
            f"SELECT min(reported_date) FROM source_records WHERE incident_id = ? AND source IN ({','.join('?' * len(NOTICES))})",
            (i["id"], *NOTICES)).fetchone()[0]
        out.append({"country": p.get("country") or "unknown", "sector": p.get("activity") or "Not Found",
                    "group": (json.loads(i["threat_actors"]) or ["unknown"])[0], "claimed": i["claimed"][:10],
                    "press": bool(p.get("press")), "matched": bool(notices), "filed": filed, "filed_by": notices})
    return out


def rate_rows(rows, key, label, minimum=1):
    g = defaultdict(lambda: [0, 0])
    for r in rows:
        g[key(r)][0] += 1
        g[key(r)][1] += r["matched"]
    return sorted(({label: k, "claims": n, "matched": m, "unmatched": n - m, "match_rate": round(m / n, 4)}
                   for k, (n, m) in g.items() if n >= minimum), key=lambda d: -d["claims"])


def main(out_dir: Path):
    conn = sqlite3.connect(f"file:{config.DB_PATH}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    rows = load(conn)
    us = [r for r in rows if r["country"] == "US" and US_FROM <= r["claimed"] <= US_TO]
    linked = conn.execute("SELECT count(DISTINCT leak_record_id) FROM record_links WHERE verdict = 'yes'").fetchone()[0]
    judged = conn.execute("SELECT count(*) FROM record_links").fetchone()[0]

    lags = sorted((date.fromisoformat(r["filed"][:10]) - date.fromisoformat(r["claimed"])).days
                  for r in us if r["matched"] and r["filed"])
    disclosed = conn.execute(f"""
        SELECT count(*), sum(sources LIKE '%ransomware_live%') FROM incidents
        WHERE country = 'US' AND attack_type IN ('ransomware', 'data_extortion')
          AND EXISTS (SELECT 1 FROM json_each(sources) s WHERE s.value IN ({','.join('?' * len(NOTICES))}))
          AND coalesce(reported_date, event_date) BETWEEN '2024-01-01' AND '2025-12-31'""", NOTICES).fetchone()
    n, m = len(us), sum(r["matched"] for r in us)
    summary = [{
        "us_claims": n, "us_matched": m, "us_match_rate": round(m / n, 4), "us_unmatched": n - m,
        "lag_median_days": statistics.median(lags), "lag_p75_days": lags[3 * len(lags) // 4],
        "lag_p90_days": lags[9 * len(lags) // 10], "pairs_judged": judged, "claims_linked_by_llm": linked,
        "disclosed_ransomware_2024_25": disclosed[0], "disclosed_also_on_leak_site": disclosed[1],
        "disclosed_never_on_leak_site_share": round(1 - disclosed[1] / disclosed[0], 4),
        "press_rate": rate_rows([r for r in us if r["press"]], lambda r: 1, "k")[0]["match_rate"],
        "no_press_rate": rate_rows([r for r in us if not r["press"]], lambda r: 1, "k")[0]["match_rate"],
    }]

    quarters = rate_rows([r for r in rows if r["country"] == "US" and "2024-01-01" <= r["claimed"] <= "2026-09-30"],
                         lambda r: f"{r['claimed'][:4]}-Q{(int(r['claimed'][5:7]) - 1) // 3 + 1}", "quarter")
    quarters.sort(key=lambda d: d["quarter"])

    uk = []
    ico = dict(conn.execute("""SELECT substr(period, 1, 4), sum(value) FROM context_series
                               WHERE series = 'ico_cyber_reports' AND breakdown = 'ransomware' GROUP BY 1"""))
    quarters_ico = dict(conn.execute("""SELECT substr(period, 1, 4), count(*) FROM context_series
                               WHERE series = 'ico_cyber_reports' AND breakdown = 'ransomware' GROUP BY 1"""))
    for y in ("2024", "2025"):
        claims = sum(1 for r in rows if r["country"] in ("GB", "UK") and r["claimed"][:4] == y)
        if y in ico and quarters_ico.get(y) == 4:
            uk.append({"year": y, "leak_site_claims": claims, "ico_ransomware_reports": int(ico[y]),
                       "reports_per_claim": round(ico[y] / claims, 2)})

    window = [r for r in rows if COUNTRY_FROM <= r["claimed"] <= COUNTRY_TO and r["country"] != "unknown"]
    per_org = {"US"}
    aggregate = set(COMPARATORS) - per_org
    countries = rate_rows(window, lambda r: r["country"], "country")[:25]
    for c in countries:
        c["official_data"] = ("named notices" if c["country"] in per_org else
                              "listed-company filings" if c["country"] in {cc for _, cc, _ in EXCHANGE_FILINGS} else
                              "aggregate counts" if c["country"] in aggregate else "none yet")

    datasets = {
        "summary": summary,
        "us_sectors": rate_rows(us, lambda r: r["sector"], "sector", 40),
        "us_groups": rate_rows(us, lambda r: r["group"], "group", MIN_GROUP),
        "us_quarters": quarters,
        "uk_aggregate": uk,
        "countries": countries,
        "national": national(rows),
        "listed": listed(conn, rows),
    }
    code = Path(__file__).read_text()
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, data in datasets.items():
        (out_dir / f"{name}.json").write_text(json.dumps({"rows": data, "meta": [
            {"label": "disclosure_gap.py", "value": code, "type": "code", "lang": "python"},
            {"label": "Input", "value": "Breachcomber database (ransomware.live claims; CA, WA, IN, MT, VT, DE, IA "
                                        "AG notices; HHS OCR; SEC 8-K; ICO statistics) and "
                                        "reference/national_breach_reports.csv (regulator and police statistics, "
                                        "each row with its source URL)"},
            {"label": "Generated", "value": date.today().isoformat()}]}, indent=1))
    print({k: len(v) for k, v in datasets.items()}, summary[0])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
