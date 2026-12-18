"""Rhode Island Attorney General: data breach notifications (manual download).

Rhode Island requires notice to the AG when a breach affects 500+ residents. The AG's
page lists the notices received since 2025 as links, "01.03.25 Norwex USA Data Breach",
each to the notice letter (PDF). riag.ri.gov answers scripts with 403, robots.txt
included, so Breachcomber fetches neither the list nor the letters. A person saves it:

  1. In a browser open https://riag.ri.gov/news-events/data-breach-notifications
  2. Save the page: Ctrl+S (Cmd+S), "Webpage, HTML only". The list is in the HTML.
  3. Put the file in data/manual/ri_ag/. Keep earlier files; repeated rows are merged.

Records carry the date posted and the organization; the letter is linked, not read,
so there is no breach date or resident count. With no files the source yields nothing.
"""

import re


from .manual_files import ManualPortal

PAGE = "https://riag.ri.gov/news-events/data-breach-notifications"


class RhodeIslandAG(ManualPortal):
    name = "ri_ag"
    description = "Rhode Island AG data breach notifications (manual download into data/manual/ri_ag/)"
    state = "RI"
    agency = "Rhode Island AG"
    page = PAGE
    columns = {
        "name": ("organization name",),
        "reported": ("date",),
        "link": ("link",),
    }
    name_suffix = re.compile(
        r"^supplemental notice of\s+"
        r"|\s*[-–]?\s*(?:supplemental notice(?: of data breach)?|(?:notice of )?data ?(?:breach|event|security incident)"
        r"(?: notification| notice)?(?: \d+)?|breach notification(?: update)?|notice of data event)(?: \(ri\))?\s*$", re.I)
