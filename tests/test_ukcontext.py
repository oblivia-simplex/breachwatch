from breachcomber.ukcontext import CATEGORIES, aggregate


def _row(ref, year="2024", quarter="Qtr 2", category="Cyber", kind="Phishing", data_type="Health data"):
    return {"BI Reference": ref, "Year": year, "Quarter": quarter, "Incident Category": category,
            "Incident Type": kind, "Data Type": data_type}


def test_reports_counted_once_despite_a_row_per_data_type():
    rows = [_row("BI1"), _row("BI1", data_type="Basic personal identifiers"), _row("BI2", kind="Ransomware")]
    cyber, every = aggregate(rows)
    assert every == {"2024-Q2": 2}
    assert cyber["2024-Q2"]["phishing"] == 1 and cyber["2024-Q2"]["ransomware"] == 1


def test_categories_and_quarters():
    rows = [
        _row("BI1", kind="Brute Force", quarter="Qtr 4"),
        _row("BI2", kind="Denial of service", quarter="Qtr 4"),
        _row("BI3", kind="Unauthorised access", quarter="Qtr 4"),
        _row("BI4", kind="Some new cyber type", quarter="Qtr 4"),  # unknown cyber types land in other_cyber
        _row("BI5", category="Non Cyber", kind="Data emailed to incorrect recipient", quarter="Qtr 4"),
    ]
    cyber, every = aggregate(rows)
    q = cyber["2024-Q4"]
    assert (q["malware_brute_force_dos"], q["unauthorised_access"], q["other_cyber"]) == (2, 1, 1)
    assert sum(q.values()) == 4 and every["2024-Q4"] == 5
    assert set(q) <= set(CATEGORIES)


def test_bom_prefixed_reference_column():
    rows = [{"﻿BI Reference": "BI9", "Year": "2019", "Quarter": "Qtr 1", "Incident Category": "Cyber",
             "Incident Type": "Malware"}]
    cyber, _ = aggregate(rows)
    assert cyber["2019-Q1"]["malware_brute_force_dos"] == 1
