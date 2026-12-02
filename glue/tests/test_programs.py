"""Unit tests for the paid-vs-VDP program classifier (pure, offline)."""
from artex_radar_glue.programs import program_is_free, program_is_paid


def test_vdp_no_bounty_is_free():
    p = {"offers_bounty": False, "max_bounty": None}
    assert program_is_paid(p) is False
    assert program_is_free(p) is True


def test_offers_bounty_true_is_paid():
    assert program_is_paid({"offers_bounty": True, "max_bounty": None}) is True


def test_positive_max_bounty_is_paid_even_if_flag_false():
    # A concrete reward beats a stale/false flag.
    assert program_is_paid({"offers_bounty": False, "max_bounty": 500}) is True


def test_zero_max_bounty_with_false_flag_is_free():
    assert program_is_free({"offers_bounty": False, "max_bounty": 0}) is True


def test_unknown_fails_open_to_paid():
    assert program_is_paid(None) is True          # unfetchable
    assert program_is_paid({}) is True            # empty DTO
    assert program_is_paid({"name": "x"}) is True  # field absent -> keep


def test_string_max_bounty_tolerated():
    assert program_is_paid({"offers_bounty": False, "max_bounty": "1000"}) is True
    assert program_is_free({"offers_bounty": False, "max_bounty": "0"}) is True
    assert program_is_paid({"offers_bounty": False, "max_bounty": "n/a"}) is False
