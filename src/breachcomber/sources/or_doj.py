"""Oregon Department of Justice: data breach notices (manual download).

Breaches affecting 250+ Oregonians must be reported to Oregon DOJ, which lists
them in its "Search Data Breach Notice" database at justice.oregon.gov. That
host's robots.txt is "User-agent: * / Disallow: /" (only /lesc/ allowed), and no
open-data copy exists (no Oregon breach dataset on data.oregon.gov or the
Socrata catalogue as of Dec 2026), so Breachcomber doesn't fetch it. A person
downloads it instead:

  1. In a browser open https://justice.oregon.gov/consumer/DataBreach/
     (linked as "Search Data Breach Notice database" from
     https://www.doj.state.or.us/consumer-protection/id-theft-data-breaches/data-breaches/).
  2. Leave the search box empty and search, or scroll the full list; if it is
     paged, set the largest page size (or save each page).
  3. Save the page: Ctrl+S (Cmd+S), format "Webpage, HTML only". If the page
     offers a CSV/Excel export, save that instead.
  4. Put the file(s) in data/manual/or_doj/, e.g. or_doj-2026-12-18.html. Keep
     earlier files; repeated rows are merged.

The notice letters linked from the list are not fetched (same robots rule).
With no files the source yields nothing. Counts, when given, are Oregonians.
"""

from .manual_files import ManualPortal

PAGE = "https://justice.oregon.gov/consumer/DataBreach/"


class OregonDOJ(ManualPortal):
    name = "or_doj"
    description = "Oregon DOJ data breach notices (manual download into data/manual/or_doj/)"
    state = "OR"
    agency = "Oregon DOJ"
    page = PAGE
    columns = {
        "name": ("organization name", "business name", "company name", "organization", "business", "company", "name"),
        "reported": ("date reported", "reported date", "date received", "date of notice", "notice date",
                     "date posted", "posted", "reported"),
        "breach": ("date of breach", "breach date", "date(s) of breach", "breach"),
        "residents": ("oregonians", "oregon residents", "oregon consumers"),
        # "Number Affected" is everyone notified, not just Oregonians (Avant, LLC: 10,986,148).
        "total": ("total", "number affected"),
    }
