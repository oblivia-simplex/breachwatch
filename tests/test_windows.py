from breachcomber.enrich.windows import Window, classify

MOVEIT = Window("MOVEit Transfer (2023)", "CVE-2023-34362", "2023-05-27", "2023-05-31", "2023-06-01")
CITRIX = Window("Citrix Bleed (2023)", "CVE-2023-4966", "2023-08-01", None, "2023-10-10")


def test_dated_victims():
    assert classify([MOVEIT], "2023-05-28", "2023-05-30") == ("zero_day", "dated")
    assert classify([CITRIX], "2023-11-02", "2023-11-02") == ("n_day", "dated")
    # A month-precision date that straddles the fix can't be told apart.
    assert classify([CITRIX], "2023-10-01", "2023-10-31") == (None, None)
    # A breach date before exploitation began is a different breach.
    assert classify([CITRIX], "2023-03-01", "2023-03-01") == (None, None)


def test_campaign_wave_before_fix():
    assert classify([MOVEIT], None, None) == ("zero_day", "campaign")
    # Citrix Bleed's exploitation ran on after the patch: membership alone says nothing.
    assert classify([CITRIX], None, None) == (None, None)
    assert classify([], None, None) == (None, None)
