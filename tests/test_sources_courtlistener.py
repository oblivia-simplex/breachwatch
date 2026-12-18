from breachcomber.sources.courtlistener import class_size, defendant, is_breach_case, settlement_amount

MOTION = """[MEMORANDUM in Support re 41 MOTION for Final Approval]
The Settlement establishes a non- reversionary $825,000.00 Settlement Fund from which benefits will be provided to the Settlement Class, consisting of 85,817 Settlement Class Members.
Class Members may claim a pro-rata cash payment of up to $350.
Class Counsel request attorneys' fees of $275,000, one-third of the Settlement Fund.
Emmanuel College agreed to make available a non-reversionary Settlement Fund of $825,000 to pay for notice and claims."""


def test_settlement_amount_and_class():
    amount, evidence = settlement_amount(MOTION)
    assert amount == 825_000 and "Settlement Fund" in evidence
    assert class_size(MOTION)[0] == 85_817


def test_ignores_counsel_resume_and_per_person_amounts():
    resume = ("Class Counsel in Econo-Med Pharmacy v. Roche, U.S. District Court. $17 million common fund recovery "
              "in TCPA class action. Settlement Class Members receive a Default Payment of $10,000 each from the fund.")
    assert settlement_amount(resume) is None


def test_defendant_from_caption():
    assert defendant("In re Harvard Pilgrim Data Security Incident Litigation") == "Harvard Pilgrim"
    assert defendant("IN RE ONIX GROUP, LLC DATA BREACH LITIGATION") == "ONIX GROUP, LLC"
    assert defendant("Watson v. OhioHealth Corp.") == "OhioHealth Corp"
    assert defendant("Smith v. Acme Health, Inc., et al.") == "Acme Health, Inc"


def test_breach_case_filter():
    assert is_breach_case("In re Doxim, Inc. Data Security Incident Litigation", [])
    wage = "Drivers allege unpaid overtime. The Gross Settlement Amount is $17,500,000. A cyberattack delayed payroll."
    assert not is_breach_case("Doe v. Earthgrains Distribution, LLC", [wage])


def test_ignores_cited_benchmark_settlements():
    brief = ("See In re Online DVD-Rental Antitrust Litig., 779 F.3d 934, 948 (9th Cir. 2015) (approving $45,000 in "
             "incentive awards, a mere .17% of the total settlement fund of $27,250,000). "
             "Yahoo!, 2020 WL 4212811, at *10 (approving a settlement fund of $117.5 million).")
    assert settlement_amount(brief) is None


def test_privacy_captions_are_not_breaches():
    assert not is_breach_case("IN RE PLAID INC. PRIVACY LITIGATION", [])
    assert is_breach_case("In re T-Mobile Customer Data Security Breach Litigation", [])
    assert defendant("In re T-Mobile Customer Data Security Breach Litigation") == "T-Mobile"


def test_ignores_fee_math_and_citation_fragments():
    for frag in ("percent of a $32 million settlement fund, reflecting a lodestar multiplier of 2.7).",
                 "settlement fund of $27,250,000”).",
                 "Litigation, No. 8:16-md-2737 (M.D. Fla.) (creating a settlement fund of $7,850,000 for the class.",
                 "The aggregated amount in controversy exceeds the sum of $5,000,000 under the Settlement."):
        assert settlement_amount(frag) is None, frag
    assert settlement_amount("EyeMed, in turn, agrees to pay $5,000,000 into a non- reversionary common fund.")[0] == 5e6


def test_ignores_nested_quotation_of_another_opinion():
    quoted = ("Courts consider the monetary benefit that will be paid to the Settlement Class and not the "
              "$3 million ‘Aggregate Cap’”).")
    assert settlement_amount(quoted) is None
