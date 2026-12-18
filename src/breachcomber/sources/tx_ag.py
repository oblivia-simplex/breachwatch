"""Texas Attorney General: data security breach reports (manual download).

Texas law (Bus. & Com. Code 521.053) requires breaches affecting 250+ Texans to be
reported to the AG, who lists each report -- entity, its address, types of
information affected, number of Texans affected, whether and how consumers were
notified, and the date published -- and removes it after one year. The list lives
on a Salesforce site (oag.my.site.com); its robots.txt allows crawling, but the
site states that automated access is unauthorized, so Breachcomber doesn't fetch
it. A person downloads it instead:

  1. In a browser open
     https://oag.my.site.com/datasecuritybreachreport/apex/DataSecurityReportsPage
     (linked as "Data Security Breach Reports" from
     https://www.texasattorneygeneral.gov/consumer-protection/data-breach-reporting).
  2. If the table is paged, choose the largest page size / "show all" so every
     row is on screen. If the page offers an Export/Download (CSV or Excel), use
     that and skip step 3.
  3. Save the page: Ctrl+S (Cmd+S), format "Webpage, HTML only".
  4. Put the file in data/manual/tx_ag/ with the date in its name, e.g.
     tx_ag-2026-12-18.html. Keep earlier files: notices fall off the live list
     after a year, and rows repeated across files are merged.

Repeat every month or two. With no files the source yields nothing.
Counts are Texans affected (qualifier US-TX). No breach dates are published, so
the date is the date published on the AG's site.
"""

from .manual_files import ManualPortal

PAGE = "https://oag.my.site.com/datasecuritybreachreport/apex/DataSecurityReportsPage"


class TexasAG(ManualPortal):
    name = "tx_ag"
    description = "Texas AG data security breach reports (manual download into data/manual/tx_ag/)"
    state = "TX"
    agency = "Texas AG"
    page = PAGE
    columns = {
        "name": ("entity or individual name", "entity name", "organization name", "name of entity", "entity"),
        "reported": ("date published", "published", "date reported", "reported date", "date received"),
        "breach": ("date of breach", "breach date", "date(s) of breach"),
        "residents": ("texans affected", "number of texans", "texans"),
        "information": ("type(s) of information", "types of information", "information affected"),
        "notice_method": ("method(s) of notice", "method of notice"),
        "consumers_notified": ("notice provided to consumers", "notice provided"),
        "city": ("city",),
        "entity_state": ("state",),
    }
