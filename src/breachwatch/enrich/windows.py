"""Exploitation windows of mass-exploitation campaigns (reference/exploitation_windows.csv).

Most victims of a mass campaign never say when they were hit, and their
disclosure comes weeks later, so per-CVE publication dates can't classify them.
A campaign's documented window can: a victim whose breach date falls wholly
before the patch was hit as a zero-day, wholly after as an n-day. And where the
whole mass-exploitation wave ended before a patch existed (MOVEit, Accellion),
membership alone implies a zero-day; that label is kept apart as "campaign".
"""

import csv
from dataclasses import dataclass
from functools import cache

from ..config import ROOT

CSV_PATH = ROOT / "reference" / "exploitation_windows.csv"


@dataclass(frozen=True)
class Window:
    campaign: str
    cve: str
    exploitation_start: str
    mass_end: str | None
    fixed: str | None  # patch date, else disclosure date: when defenders could act

    @property
    def wave_before_fix(self) -> bool:
        return bool(self.mass_end and self.fixed and self.mass_end < self.fixed)


@cache
def load() -> tuple[Window, ...]:
    if not CSV_PATH.exists():
        return ()
    out = []
    with CSV_PATH.open(newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if not r.get("exploitation_start"):
                continue
            out.append(Window(r["campaign"].strip(), r["cve"].strip().upper(), r["exploitation_start"],
                              r.get("mass_exploitation_end") or None,
                              r.get("patch_date") or r.get("disclosure_date") or None))
    return tuple(out)


def windows_for(cves: set[str], campaign: str | None) -> list[Window]:
    return [w for w in load() if w.cve in cves or (campaign and w.campaign == campaign)]


def classify(wins: list[Window], earliest: str | None, latest: str | None) -> tuple[str | None, str | None]:
    """(timing, basis) from a breach-date range [earliest, latest] against campaign windows.

    basis "dated": the victim's own breach date settles it; "campaign": no usable date,
    but the campaign's whole wave preceded any fix."""
    if not wins:
        return None, None
    fixed = min((w.fixed for w in wins if w.fixed), default=None)
    start = min(w.exploitation_start for w in wins)
    if earliest and latest and fixed:
        if latest < fixed and earliest >= start:
            return "zero_day", "dated"
        if earliest >= fixed:
            return "n_day", "dated"
        return None, None  # straddles the fix: can't tell
    if not earliest and all(w.wave_before_fix for w in wins):
        return "zero_day", "campaign"
    return None, None
