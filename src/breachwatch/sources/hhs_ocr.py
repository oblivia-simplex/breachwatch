"""HHS Office for Civil Rights HIPAA breach portal ("the Wall of Shame").

US breaches of protected health information affecting 500+ individuals.
The portal is a JSF/PrimeFaces app with two tables, "Under Investigation"
and "Archive" (closed cases; these carry a narrative description). Each has a
CSV export reachable only through a stateful form POST, so we replay the
clicks: front page -> "View HIPAA Breach Reports" -> (tab change) -> CSV.
"""

import csv
import hashlib
import io
import re
from collections.abc import Iterator

from bs4 import BeautifulSoup

from .. import http
from ..config import START_DATE
from ..models import Fact, RawRecord
from ..normalize import iso_date, parse_number
from .base import Source, structured

BASE = "https://ocrportal.hhs.gov/ocr/breach/"
REPORT = BASE + "breach_report_hip.jsf"
COLUMNS = ("name", "state", "entity_type", "individuals_affected", "submission_date",
           "breach_type", "location", "business_associate", "description")


def _form_fields(html: str) -> dict[str, str]:
    """Current values of the `ocrForm` inputs, as a browser would submit them."""
    form = BeautifulSoup(html, "lxml").find("form", id="ocrForm")
    fields = {}
    for el in form.find_all(["input", "select", "textarea"]):
        name = el.get("name")
        if not name or el.get("type") in ("submit", "image", "button"):
            continue
        if el.get("type") in ("checkbox", "radio") and not el.has_attr("checked"):
            continue
        if el.name == "select":
            opt = el.find("option", selected=True)
            fields[name] = opt.get("value", "") if opt else ""
        else:
            fields[name] = el.get("value", "")
    return fields


def _command_id(html: str, pattern: str) -> str:
    """JSF id of the command link whose markup that follows it matches `pattern`."""
    m = re.search(r"\{'(ocrForm:j_idt\d+)':'[^']+'\},''\);return false\"[^>]*>\s*" + pattern, html)
    if not m:
        raise RuntimeError(f"HHS portal layout changed: no command link matching {pattern!r}")
    return m.group(1)


def _post(fields: dict[str, str], url: str = REPORT, **kwargs):
    # The form is multipart/form-data.
    return http.client().post(url, files={k: (None, v) for k, v in fields.items()}, **kwargs)


def download_csvs() -> dict[str, str]:
    """Return {"open": csv_text, "archive": csv_text}."""
    front = http.get(BASE + "breach_frontpage.jsf").text
    view_reports = _command_id(front, r"View HIPAA Breach Reports")
    page = _post({**_form_fields(front), view_reports: view_reports}, BASE + "breach_frontpage.jsf").text
    csv_link = _command_id(page, r'<img[^>]*src="/ocr/images/icons/csv')
    fields = _form_fields(page)
    tabview = next(k.removesuffix("_activeIndex") for k in fields if k.endswith("_activeIndex"))

    out = {"open": _post({**fields, csv_link: csv_link}).text}

    # Switch to the Archive tab (PrimeFaces partial request), then export again.
    page = http.client().get(REPORT).text
    fields = _form_fields(page)
    resp = _post(
        {**fields,
         "javax.faces.partial.ajax": "true",
         "javax.faces.source": tabview,
         "javax.faces.partial.execute": tabview,
         "javax.faces.partial.render": "ocrForm:breachReports ocrForm:results",
         "javax.faces.behavior.event": "tabChange",
         "javax.faces.partial.event": "tabChange",
         f"{tabview}_newTab": f"{tabview}:archiveTab",
         f"{tabview}_tabindex": "1",
         f"{tabview}_activeIndex": "1"},
        headers={"Faces-Request": "partial/ajax", "X-Requested-With": "XMLHttpRequest"},
    )
    if m := re.search(r"ViewState[^>]*><!\[CDATA\[([^\]]+)", resp.text):
        fields["javax.faces.ViewState"] = m.group(1)
    fields[f"{tabview}_activeIndex"] = "1"
    out["archive"] = _post({**fields, csv_link: csv_link}).text
    for table, text in out.items():
        if not text.lstrip().startswith('"'):
            raise RuntimeError(f"HHS {table} export did not return CSV")
    return out


def parse_csv(text: str, table: str) -> Iterator[RawRecord]:
    rows = csv.reader(io.StringIO(text))
    next(rows, None)  # header has unusable JSF component names for two columns
    # No id is published. The same entity sometimes files several reports on one
    # day (typically a business associate filing per covered-entity client), so
    # we merge filings sharing name + state + submission date into one record
    # whose count is the sum.
    groups: dict[str, list[dict]] = {}
    for row in rows:
        if len(row) < len(COLUMNS):
            continue
        r = dict(zip(COLUMNS, (c.strip() for c in row)))
        r["submission_date"] = iso_date(r["submission_date"])
        if not r["name"] or not r["submission_date"]:
            continue
        key = hashlib.sha1(f"{r['name'].lower()}|{r['state']}|{r['submission_date']}".encode()).hexdigest()[:16]
        groups.setdefault(key, []).append(r)

    for key, filings in groups.items():
        r = dict(filings[0])
        if len(filings) > 1:
            counts = [parse_number(f["individuals_affected"]) or 0 for f in filings]
            r["individuals_affected"] = str(int(sum(counts)))
            r["description"] = "\n\n".join(dict.fromkeys(f["description"] for f in filings if f["description"]))
            r["filings"] = filings
        r["table"] = table
        submitted = r["submission_date"]
        yield RawRecord(
            source_key=key,
            payload=r,
            org_name=r["name"],
            reported_date=submitted,
            url=REPORT,
            title=f"{r['name']} ({r['state']}): {r['breach_type']} — {r['location']}",
            body=r["description"] or None,
        )


class HHSOCR(Source):
    name = "hhs_ocr"
    description = "HHS OCR HIPAA breach portal (US healthcare, 500+ individuals)"
    narrative = True  # archive rows carry OCR's narrative of the breach

    def fetch(self, since: str | None) -> Iterator[RawRecord]:
        cutoff = max(since or START_DATE, START_DATE)
        # The export is the whole table either way; filter locally.
        for table, text in download_csvs().items():
            for rec in parse_csv(text, table):
                if rec.reported_date >= cutoff:
                    yield rec

    def extract(self, rec: RawRecord) -> list[Fact]:
        p = rec.payload
        facts = [structured("country", "US", 0.95), structured("sector", "healthcare", 0.95)]
        if (n := parse_number(p.get("individuals_affected", ""))) is not None:
            # OCR counts are total individuals affected, not residents of one state.
            facts.append(structured("records_affected", int(n), 0.9, qualifier="global"))

        breach_type = p.get("breach_type", "").lower()
        locations = {s.strip().lower() for s in p.get("location", "").split(",")}
        evidence = f"Type: {p.get('breach_type')}; Location: {p.get('location')}"
        # Mappings (only where the category genuinely implies the access vector):
        #   Theft / Loss               -> physical (stolen/lost device or paper)
        #   Improper Disposal          -> physical, accidental exposure
        #   Hacking/IT Incident + Email -> phishing, weakly: most hacked-email cases
        #                                 are phished mailboxes, but some are
        #                                 credential stuffing or misdirected access
        #   Business associate present -> supply_chain, weakly: the breach occurred
        #                                 at a vendor, which may or may not be how
        #                                 the attacker got in
        #   Unauthorized Access/Disclosure -> no access vector (mostly insiders or
        #                                 misdirected mail, but too mixed to say)
        # The two weak mappings are proxies, not a stated cause: qualifier "inferred"
        # keeps them out of the reported-cause counts.
        if "theft" in breach_type or "loss" in breach_type:
            facts.append(structured("initial_access", "physical", 0.8, evidence=evidence))
        elif "improper disposal" in breach_type:
            facts.append(structured("initial_access", "physical", 0.6, evidence=evidence))
            facts.append(structured("attack_type", "accidental_exposure", 0.7, evidence=evidence))
        elif "hacking" in breach_type:
            if "email" in locations:
                facts.append(structured("initial_access", "phishing", 0.5, qualifier="inferred", evidence=evidence))
        if p.get("business_associate", "").lower() == "yes":
            facts.append(structured("initial_access", "supply_chain", 0.5, qualifier="inferred",
                                    evidence="Business associate present: Yes"))
            # The flag does state third-party involvement (a BA held the data), even
            # though it doesn't say how the attacker got in.
            facts.append(structured("third_party", "vendor_breach", 0.8, evidence="Business associate present: Yes"))
        return facts
