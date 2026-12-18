"""Maine Attorney General: data breach notifications (manual download).

Maine lists every breach notice it receives in the AG's notice viewer, with a
detail page per notice (total and Maine persons affected, breach dates, how the
breach occurred, the consumer letter). maine.gov answers scripts with 403 --
including for robots.txt -- so Breachcomber doesn't fetch it. A person downloads
the list instead:

  1. In a browser open
     https://www.maine.gov/agviewer/content/ag/985235c7-cb95-4be2-8792-a1252b4f8318/list.html
     (the "Data Breach Notifications" list linked from
     https://www.maine.gov/ag/consumer/identity_theft/ ).
  2. If the list is paged or filtered by year, show all rows (or save one file
     per page/year).
  3. Save the page: Ctrl+S (Cmd+S), format "Webpage, HTML only".
  4. Put the file(s) in data/manual/me_ag/, e.g. me_ag-2026-12-18.html. Keep
     earlier files; repeated rows are merged.

If the viewer offers a CSV/Excel export, save that into the same folder instead.
With no files the source yields nothing. Counts, when a column gives them, are
Maine residents (US-ME); a "total" column is everyone notified.
"""

from .manual_files import ManualPortal

PAGE = "https://www.maine.gov/agviewer/content/ag/985235c7-cb95-4be2-8792-a1252b4f8318/list.html"


class MaineAG(ManualPortal):
    name = "me_ag"
    description = "Maine AG data breach notifications (manual download into data/manual/me_ag/)"
    state = "ME"
    agency = "Maine AG"
    page = PAGE
    columns = {
        "name": ("organization name", "entity name", "organization", "entity", "company"),
        "reported": ("date reported", "reported", "date of notice", "notification date", "date received"),
        "breach": ("breach occurred", "date(s) breach", "date of breach", "breach date"),
        "residents": ("maine residents", "maine persons", "residents affected"),
        "total": ("total number", "total persons", "total affected", "total"),
        "information": ("information acquired", "information affected", "type of information"),
    }
