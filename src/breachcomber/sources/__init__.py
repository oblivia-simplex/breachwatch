"""Importing this package registers every source in base.REGISTRY."""

import importlib

from .base import REGISTRY, Source

_MODULES = ("hibp", "ransomware_live", "us_state_ag", "hhs_ocr", "vcdb", "news_rss", "sec_8k", "hackingincidents_ai", "sec_tracker", "ico_enforcement",
            "mt_doj", "in_ag", "de_ag", "ia_ag", "vt_ag", "courtlistener", "gdelt", "tw_mops", "br_cvm",
            "ma_ocabr", "md_ag", "nh_doj", "sc_dca", "tx_ag", "me_ag", "or_doj", "ri_ag")

for _name in _MODULES:
    try:
        importlib.import_module(f"{__name__}.{_name}")
    except ModuleNotFoundError as e:
        if e.name != f"{__name__}.{_name}":
            raise

__all__ = ["REGISTRY", "Source"]
